const std = @import("std");
const linux = std.os.linux;

const MPOL_BIND: usize = 2;
const MADV_MERGEABLE: usize = 12;
const PROT_READ_WRITE: usize = 0x1 | 0x2;
const MAP_PRIVATE_ANONYMOUS: usize = 0x02 | 0x20;
const PAGE_SIZE: usize = 4096;

fn isSysErr(rc: usize) bool {
    const signed: isize = @bitCast(rc);
    return signed < 0 and signed >= -4095;
}

fn alignPage(size: usize) ?usize {
    const added = std.math.add(usize, size, PAGE_SIZE - 1) catch return null;
    return added & ~(PAGE_SIZE - 1);
}

fn nodeToMask(node: c_int) ?u64 {
    if (node < 0 or node >= 64) return null;
    return @as(u64, 1) << @intCast(node);
}

export fn phantom_numa_bind_node(node: c_int) c_int {
    const nodemask = nodeToMask(node) orelse return -1;
    const rc = linux.syscall3(
        .set_mempolicy,
        MPOL_BIND,
        @intFromPtr(&nodemask),
        @as(usize, 64),
    );
    return if (isSysErr(rc)) -1 else 0;
}

export fn phantom_numa_alloc_on_node(size: usize, node: c_int) ?*anyopaque {
    if (size == 0) return null;
    const nodemask = nodeToMask(node) orelse return null;
    const aligned_size = alignPage(size) orelse return null;

    const addr = linux.syscall6(
        .mmap,
        0,
        aligned_size,
        PROT_READ_WRITE,
        MAP_PRIVATE_ANONYMOUS,
        @as(usize, @bitCast(@as(isize, -1))),
        0,
    );
    if (isSysErr(addr)) return null;

    const mbind_rc = linux.syscall6(
        .mbind,
        addr,
        aligned_size,
        MPOL_BIND,
        @intFromPtr(&nodemask),
        @as(usize, 64),
        0,
    );
    if (isSysErr(mbind_rc)) {
        _ = linux.syscall2(.munmap, addr, aligned_size);
        return null;
    }

    return @ptrFromInt(addr);
}

export fn phantom_numa_free(start: ?*anyopaque, size: usize) void {
    const ptr = start orelse return;
    if (size == 0) return;
    const aligned_size = alignPage(size) orelse return;
    _ = linux.syscall2(.munmap, @intFromPtr(ptr), aligned_size);
}

export fn phantom_ksm_advise_mergeable(addr: ?*anyopaque, len: usize) c_int {
    const ptr = addr orelse return -1;
    if (len == 0) return -1;
    const rc = linux.syscall3(.madvise, @intFromPtr(ptr), len, MADV_MERGEABLE);
    return if (isSysErr(rc)) -1 else 0;
}
