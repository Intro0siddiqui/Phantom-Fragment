//! Zero-libc Linux Kernel Primitives
//!
//! Irreducible raw Linux syscalls that lack safe `nix` wrappers or require
//! async-signal-safe post-fork execution, exposed behind a tiny C ABI for
//! `kernel-rs`.

const std = @import("std");
const linux = std.os.linux;

const AF_INET: usize = 2;
const SOCK_DGRAM: usize = 2;
const SOCK_CLOEXEC: usize = 0x80000;
const SIOCGIFFLAGS: usize = 0x8913;
const SIOCSIFFLAGS: usize = 0x8914;
const IFF_UP: i16 = 0x1;

const PR_CAPBSET_DROP: usize = 24;
const PR_SET_NO_NEW_PRIVS: usize = 38;
const PR_CAP_AMBIENT: usize = 47;
const PR_CAP_AMBIENT_RAISE: usize = 2;
const PR_CAP_AMBIENT_CLEAR_ALL: usize = 4;
const LINUX_CAPABILITY_VERSION_3: u32 = 0x20080522;

const TIOCGWINSZ: usize = 0x5413;
const TIOCSWINSZ: usize = 0x5414;
const TIOCSCTTY: usize = 0x540E;

const AT_EMPTY_PATH: usize = 0x1000;
const MOUNT_ATTR_RDONLY: u64 = 0x00000001;
const O_CLOEXEC: usize = 0o2000000;
const F_SETFD: usize = 2;
const FD_CLOEXEC: usize = 1;

fn sysErr(ret: usize) ?c_int {
    const signed: isize = @bitCast(ret);
    if (signed < 0 and signed >= -4095) {
        return @intCast(signed);
    }
    return null;
}

const IfReq = extern struct {
    name: [16]u8 = @splat(0),
    flags: i16 = 0,
    pad: [22]u8 = @splat(0),
};

const CapHeader = extern struct {
    version: u32,
    pid: i32,
};

const CapData = extern struct {
    effective: u32,
    permitted: u32,
    inheritable: u32,
};

const WinSize = extern struct {
    row: u16 = 0,
    col: u16 = 0,
    xpixel: u16 = 0,
    ypixel: u16 = 0,
};

const MountAttr = extern struct {
    attr_set: u64,
    attr_clr: u64,
    propagation: u64,
    userns_fd: u64,
};

/// Bring up the loopback (`lo`) interface inside the current network namespace.
/// Async-signal-safe: allocates nothing and spawns no threads.
/// Returns 0 on success or negative `-errno` on failure.
export fn phantom_bring_up_loopback() c_int {
    const fd_ret = linux.syscall3(.socket, AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (sysErr(fd_ret)) |err| return err;
    defer _ = linux.syscall1(.close, fd_ret);

    var ifr = IfReq{};
    ifr.name[0] = 'l';
    ifr.name[1] = 'o';

    if (sysErr(linux.syscall3(.ioctl, fd_ret, SIOCGIFFLAGS, @intFromPtr(&ifr)))) |err| {
        return err;
    }
    ifr.flags |= IFF_UP;
    if (sysErr(linux.syscall3(.ioctl, fd_ret, SIOCSIFFLAGS, @intFromPtr(&ifr)))) |err| {
        return err;
    }
    return 0;
}

/// Drop bounding capabilities `0..=last_cap`, clear effective/permitted/inheritable
/// capability sets, and enable `PR_SET_NO_NEW_PRIVS`.
/// Returns 0 on success, -1 if `capset` fails, -2 if `PR_SET_NO_NEW_PRIVS` fails.
export fn phantom_drop_caps(last_cap: c_int) c_int {
    var cap: c_int = 0;
    while (cap <= last_cap) : (cap += 1) {
        _ = linux.syscall5(.prctl, PR_CAPBSET_DROP, @as(usize, @intCast(cap)), 0, 0, 0);
    }

    const header = CapHeader{
        .version = LINUX_CAPABILITY_VERSION_3,
        .pid = 0,
    };
    const data = [2]CapData{
        .{ .effective = 0, .permitted = 0, .inheritable = 0 },
        .{ .effective = 0, .permitted = 0, .inheritable = 0 },
    };
    if (sysErr(linux.syscall2(.capset, @intFromPtr(&header), @intFromPtr(&data))) != null) {
        return -1;
    }
    if (sysErr(linux.syscall5(.prctl, PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)) != null) {
        return -2;
    }
    return 0;
}

/// Drop bounding capabilities `0..=last_cap` except those in `keep_mask`,
/// restrict effective/permitted/inheritable sets to `current_permitted & keep_mask`,
/// raise retained capabilities in the ambient set (best-effort as supported by
/// kernel/userns), and always enable `PR_SET_NO_NEW_PRIVS`.
/// Returns 0 on success, -1 if `capset` fails, -2 if `PR_SET_NO_NEW_PRIVS` fails,
/// or -3 if `capget` fails.
export fn phantom_drop_caps_except(last_cap: c_int, keep_mask: u64) c_int {
    if (keep_mask == 0) {
        return phantom_drop_caps(last_cap);
    }

    var cap: c_int = 0;
    while (cap <= last_cap) : (cap += 1) {
        const keep = cap >= 0 and cap < 64 and ((keep_mask >> @as(u6, @intCast(cap))) & 1) != 0;
        if (!keep) {
            _ = linux.syscall5(.prctl, PR_CAPBSET_DROP, @as(usize, @intCast(cap)), 0, 0, 0);
        }
    }

    const header = CapHeader{
        .version = LINUX_CAPABILITY_VERSION_3,
        .pid = 0,
    };
    var current = [2]CapData{
        .{ .effective = 0, .permitted = 0, .inheritable = 0 },
        .{ .effective = 0, .permitted = 0, .inheritable = 0 },
    };
    if (sysErr(linux.syscall2(.capget, @intFromPtr(&header), @intFromPtr(&current))) != null) {
        return -3;
    }

    const keep_lo: u32 = @as(u32, @truncate(keep_mask)) & current[0].permitted;
    const keep_hi: u32 = @as(u32, @truncate(keep_mask >> 32)) & current[1].permitted;
    const effective_keep: u64 = @as(u64, keep_lo) | (@as(u64, keep_hi) << 32);

    const data = [2]CapData{
        .{ .effective = keep_lo, .permitted = keep_lo, .inheritable = keep_lo },
        .{ .effective = keep_hi, .permitted = keep_hi, .inheritable = keep_hi },
    };
    if (sysErr(linux.syscall2(.capset, @intFromPtr(&header), @intFromPtr(&data))) != null) {
        return -1;
    }

    // Clear ambient first, then raise each retained capability so non-file-cap
    // binaries preserve them across execve(). Best-effort on older kernels.
    _ = linux.syscall5(.prctl, PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0);
    cap = 0;
    while (cap <= last_cap and cap < 64) : (cap += 1) {
        if (((effective_keep >> @as(u6, @intCast(cap))) & 1) != 0) {
            _ = linux.syscall5(.prctl, PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, @as(usize, @intCast(cap)), 0, 0);
        }
    }

    if (sysErr(linux.syscall5(.prctl, PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)) != null) {
        return -2;
    }
    return 0;
}

/// Query terminal window size via `TIOCGWINSZ`.
/// Returns 0 on success or negative `-errno` on failure.
export fn phantom_tty_get_winsize(fd: c_int, rows: *u16, cols: *u16) c_int {
    if (fd < 0) return -9; // -EBADF
    var ws = WinSize{};
    if (sysErr(linux.syscall3(.ioctl, @as(usize, @intCast(fd)), TIOCGWINSZ, @intFromPtr(&ws)))) |err| {
        return err;
    }
    rows.* = ws.row;
    cols.* = ws.col;
    return 0;
}

/// Set terminal window size via `TIOCSWINSZ`.
/// Returns 0 on success or negative `-errno` on failure.
export fn phantom_tty_set_winsize(fd: c_int, rows: u16, cols: u16) c_int {
    if (fd < 0) return -9; // -EBADF
    const ws = WinSize{ .row = rows, .col = cols };
    if (sysErr(linux.syscall3(.ioctl, @as(usize, @intCast(fd)), TIOCSWINSZ, @intFromPtr(&ws)))) |err| {
        return err;
    }
    return 0;
}

/// Acquire `fd` as the calling session's controlling terminal via `TIOCSCTTY`.
/// Returns 0 on success or negative `-errno` on failure.
export fn phantom_tty_set_ctty(fd: c_int) c_int {
    if (fd < 0) return -9; // -EBADF
    if (sysErr(linux.syscall3(.ioctl, @as(usize, @intCast(fd)), TIOCSCTTY, 0))) |err| {
        return err;
    }
    return 0;
}

/// Close all file descriptors `>= first_fd` using `close_range(2)`.
/// Returns 0 on success or negative `-errno` on failure (e.g. `-ENOSYS` on < 5.9).
export fn phantom_close_range_from(first_fd: c_uint) c_int {
    if (sysErr(linux.syscall3(
        .close_range,
        @as(usize, first_fd),
        @as(usize, std.math.maxInt(u32)),
        0,
    ))) |err| {
        return err;
    }
    return 0;
}

/// Open a pidfd for `pid` via `pidfd_open(2)`.
/// Returns the non-negative fd on success or negative `-errno` on failure.
export fn phantom_pidfd_open(pid: c_int, flags: c_uint) c_int {
    const ret = linux.syscall2(
        .pidfd_open,
        @as(usize, @bitCast(@as(isize, pid))),
        @as(usize, flags),
    );
    if (sysErr(ret)) |err| return err;
    return @intCast(ret);
}

/// Enter `path` with `chroot(2)` and immediately `chdir("/")`.
/// Returns 0 on success, -1 if `chroot` failed, -2 if `chdir("/")` failed.
export fn phantom_chroot_chdir(path: [*:0]const u8) c_int {
    if (sysErr(linux.syscall1(.chroot, @intFromPtr(path))) != null) {
        return -1;
    }
    if (sysErr(linux.syscall1(.chdir, @intFromPtr("/\x00"))) != null) {
        return -2;
    }
    return 0;
}

/// Apply `MOUNT_ATTR_RDONLY` to the mount referenced by `dirfd` via `mount_setattr(2)`.
/// Returns 0 on success or negative `-errno` on failure.
export fn phantom_mount_setattr_rdonly(dirfd: c_int) c_int {
    if (dirfd < 0) return -9; // -EBADF
    const attr = MountAttr{
        .attr_set = MOUNT_ATTR_RDONLY,
        .attr_clr = 0,
        .propagation = 0,
        .userns_fd = 0,
    };
    if (sysErr(linux.syscall5(
        .mount_setattr,
        @as(usize, @intCast(dirfd)),
        @intFromPtr("\x00"),
        AT_EMPTY_PATH,
        @intFromPtr(&attr),
        @sizeOf(MountAttr),
    ))) |err| {
        return err;
    }
    return 0;
}

/// Terminate the process immediately via `exit_group(2)` without running
/// atexit handlers or flushing stdio buffers (async-signal-safe).
export fn phantom_exit_raw(code: c_int) noreturn {
    _ = linux.syscall1(.exit_group, @as(usize, @bitCast(@as(isize, code))));
    unreachable;
}

/// Set `FD_CLOEXEC` on `fd` via `fcntl(F_SETFD, FD_CLOEXEC)`.
/// Returns 0 on success or negative `-errno` on failure.
export fn phantom_set_cloexec(fd: c_int) c_int {
    if (fd < 0) return -9; // -EBADF
    if (sysErr(linux.syscall3(.fcntl, @as(usize, @intCast(fd)), F_SETFD, FD_CLOEXEC))) |err| {
        return err;
    }
    return 0;
}

/// Duplicate `old_fd` onto `new_fd` with `O_CLOEXEC` atomically via `dup3(2)`.
/// If `old_fd == new_fd`, sets `FD_CLOEXEC` in place.
/// Returns 0 on success or negative `-errno` on failure.
export fn phantom_dup_cloexec(old_fd: c_int, new_fd: c_int) c_int {
    if (old_fd < 0 or new_fd < 0) return -9; // -EBADF
    if (old_fd == new_fd) return phantom_set_cloexec(old_fd);
    if (sysErr(linux.syscall3(
        .dup3,
        @as(usize, @intCast(old_fd)),
        @as(usize, @intCast(new_fd)),
        O_CLOEXEC,
    ))) |err| {
        return err;
    }
    return 0;
}
