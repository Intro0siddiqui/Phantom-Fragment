//! Safe Rust wrappers over Phantom Fragment's zero-libc Zig kernel primitives.
//!
//! Centralizes the irreducible raw Linux syscalls (`ioctl`, `capset`, `prctl`,
//! `close_range`, `pidfd_open`, `chroot`, `mount_setattr`, `_exit`) behind one
//! audited boundary so higher-level crates can enforce `#![deny(unsafe_code)]`.

use std::ffi::{CStr, c_int, c_uint};
use std::os::unix::io::{FromRawFd, OwnedFd, RawFd};

unsafe extern "C" {
    fn phantom_bring_up_loopback() -> c_int;
    fn phantom_drop_caps(last_cap: c_int) -> c_int;
    fn phantom_drop_caps_except(last_cap: c_int, keep_mask: u64) -> c_int;
    fn phantom_tty_get_winsize(fd: c_int, rows: *mut u16, cols: *mut u16) -> c_int;
    fn phantom_tty_set_winsize(fd: c_int, rows: u16, cols: u16) -> c_int;
    fn phantom_tty_set_ctty(fd: c_int) -> c_int;
    fn phantom_close_range_from(first_fd: c_uint) -> c_int;
    fn phantom_pidfd_open(pid: c_int, flags: c_uint) -> c_int;
    fn phantom_chroot_chdir(path: *const std::ffi::c_char) -> c_int;
    fn phantom_mount_setattr_rdonly(dirfd: c_int) -> c_int;
    fn phantom_set_cloexec(fd: c_int) -> c_int;
    fn phantom_dup_cloexec(old_fd: c_int, new_fd: c_int) -> c_int;
    fn phantom_exit_raw(code: c_int) -> !;
}

/// Bring up the loopback (`lo`) interface inside the current network namespace.
///
/// Async-signal-safe: performs no allocations and spawns no threads.
pub fn bring_up_loopback() -> Result<(), i32> {
    // SAFETY: self-contained syscall sequence operating only on stack memory.
    let rc = unsafe { phantom_bring_up_loopback() };
    if rc == 0 { Ok(()) } else { Err(-rc) }
}

/// Drop bounding capabilities `0..=last_cap`, clear the calling thread's
/// effective/permitted/inheritable capability sets, and set `PR_SET_NO_NEW_PRIVS`.
///
/// Returns a static step name on failure so callers can report errors without
/// allocating post-fork.
pub fn drop_caps(last_cap: i32) -> Result<(), &'static str> {
    // SAFETY: invokes prctl(PR_CAPBSET_DROP), capset(2), and prctl(PR_SET_NO_NEW_PRIVS)
    // using stack-allocated Linux ABI structs.
    match unsafe { phantom_drop_caps(last_cap as c_int) } {
        0 => Ok(()),
        -1 => Err("capset failed"),
        _ => Err("prctl(PR_SET_NO_NEW_PRIVS) failed"),
    }
}

/// Drop all capabilities except those set in `keep_mask` (intersected with the
/// process's current permitted set so privileges can never escalate), raise the
/// retained capabilities in the ambient set as supported by the kernel/userns,
/// and always enable `PR_SET_NO_NEW_PRIVS`.
///
/// When `keep_mask == 0`, behaves identically to [`drop_caps`].
pub fn drop_caps_except(last_cap: i32, keep_mask: u64) -> Result<(), &'static str> {
    // SAFETY: invokes capget(2), prctl(PR_CAPBSET_DROP), capset(2),
    // prctl(PR_CAP_AMBIENT), and prctl(PR_SET_NO_NEW_PRIVS) using stack memory.
    match unsafe { phantom_drop_caps_except(last_cap as c_int, keep_mask) } {
        0 => Ok(()),
        -1 => Err("capset failed"),
        -3 => Err("capget failed"),
        _ => Err("prctl(PR_SET_NO_NEW_PRIVS) failed"),
    }
}

/// Query terminal window dimensions `(rows, cols)` via `TIOCGWINSZ`.
pub fn tty_get_winsize(fd: RawFd) -> Result<(u16, u16), i32> {
    let mut rows = 0u16;
    let mut cols = 0u16;
    // SAFETY: `rows` and `cols` are valid writable stack pointers.
    let rc = unsafe { phantom_tty_get_winsize(fd as c_int, &mut rows, &mut cols) };
    if rc == 0 { Ok((rows, cols)) } else { Err(-rc) }
}

/// Set terminal window dimensions via `TIOCSWINSZ`.
pub fn tty_set_winsize(fd: RawFd, rows: u16, cols: u16) -> Result<(), i32> {
    // SAFETY: passes scalar values into TIOCSWINSZ ioctl.
    let rc = unsafe { phantom_tty_set_winsize(fd as c_int, rows, cols) };
    if rc == 0 { Ok(()) } else { Err(-rc) }
}

/// Acquire `fd` as the calling session's controlling terminal via `TIOCSCTTY`.
pub fn tty_set_ctty(fd: RawFd) -> Result<(), i32> {
    // SAFETY: invokes TIOCSCTTY ioctl on `fd`.
    let rc = unsafe { phantom_tty_set_ctty(fd as c_int) };
    if rc == 0 { Ok(()) } else { Err(-rc) }
}

/// Close all file descriptors `>= first_fd` via `close_range(2)`.
pub fn close_range_from(first_fd: u32) -> Result<(), i32> {
    // SAFETY: close_range(2) safely ignores unopened descriptors in the range.
    let rc = unsafe { phantom_close_range_from(first_fd as c_uint) };
    if rc == 0 { Ok(()) } else { Err(-rc) }
}

/// Open a pidfd for `pid` via `pidfd_open(2)` and wrap it in an [`OwnedFd`].
pub fn pidfd_open(pid: i32, flags: u32) -> Result<OwnedFd, i32> {
    // SAFETY: `phantom_pidfd_open` returns a fresh kernel fd >= 0 or negative -errno.
    let fd = unsafe { phantom_pidfd_open(pid as c_int, flags as c_uint) };
    if fd >= 0 {
        // SAFETY: `fd` was just created by `pidfd_open(2)` and is uniquely owned here.
        Ok(unsafe { OwnedFd::from_raw_fd(fd as RawFd) })
    } else {
        Err(-fd)
    }
}

/// Switch root to `path` via `chroot(2)` and immediately `chdir("/")`.
///
/// Returns `"chroot"` or `"chdir /"` on failure so post-fork callers can report
/// the failing step without allocating.
pub fn chroot_chdir(path: &CStr) -> Result<(), &'static str> {
    // SAFETY: `path` is a valid NUL-terminated C string.
    match unsafe { phantom_chroot_chdir(path.as_ptr()) } {
        0 => Ok(()),
        -1 => Err("chroot"),
        _ => Err("chdir /"),
    }
}

/// Apply `MOUNT_ATTR_RDONLY` to the mount referenced by `dirfd` via `mount_setattr(2)`.
pub fn mount_setattr_rdonly(dirfd: RawFd) -> Result<(), i32> {
    // SAFETY: `mount_setattr(2)` operates on `dirfd` with AT_EMPTY_PATH and a
    // stack-allocated `mount_attr` struct inside `kernel.zig`.
    let rc = unsafe { phantom_mount_setattr_rdonly(dirfd as c_int) };
    if rc == 0 { Ok(()) } else { Err(-rc) }
}

/// Set `FD_CLOEXEC` on `fd` via `fcntl(F_SETFD, FD_CLOEXEC)`.
pub fn set_cloexec(fd: RawFd) -> Result<(), i32> {
    // SAFETY: invokes fcntl(F_SETFD, FD_CLOEXEC) on `fd`.
    let rc = unsafe { phantom_set_cloexec(fd as c_int) };
    if rc == 0 { Ok(()) } else { Err(-rc) }
}

/// Duplicate `old_fd` onto `new_fd` with `O_CLOEXEC` atomically via `dup3(2)`.
pub fn dup_cloexec(old_fd: RawFd, new_fd: RawFd) -> Result<(), i32> {
    // SAFETY: invokes dup3(old_fd, new_fd, O_CLOEXEC) (or F_SETFD when equal).
    let rc = unsafe { phantom_dup_cloexec(old_fd as c_int, new_fd as c_int) };
    if rc == 0 { Ok(()) } else { Err(-rc) }
}

/// Terminate the current process immediately via `exit_group(2)`.
///
/// Async-signal-safe: skips atexit handlers and stdio buffer flushes.
pub fn exit_raw(code: i32) -> ! {
    // SAFETY: `exit_group(2)` terminates the process and never returns.
    unsafe { phantom_exit_raw(code as c_int) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tty_winsize_rejects_negative_fd() {
        assert!(tty_get_winsize(-1).is_err());
        assert!(tty_set_winsize(-1, 24, 80).is_err());
        assert!(tty_set_ctty(-1).is_err());
    }

    #[test]
    fn mount_setattr_rejects_negative_fd() {
        assert!(mount_setattr_rdonly(-1).is_err());
    }

    #[test]
    fn pidfd_open_current_process_succeeds() {
        let pid = std::process::id() as i32;
        match pidfd_open(pid, 0) {
            Ok(fd) => drop(fd),
            Err(errno) => {
                // Only ENOSYS (38) is acceptable on very old kernels (< 5.3).
                assert_eq!(errno, 38, "unexpected pidfd_open errno: {errno}");
            }
        }
    }
}
