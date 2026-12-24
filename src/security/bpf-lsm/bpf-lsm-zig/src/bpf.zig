//! Minimalist Linux `bpf(2)` syscall wrappers with zero external dependencies.
//!
//! Layouts match `/usr/include/linux/bpf.h` on 64-bit Linux.

const std = @import("std");
const linux = std.os.linux;

pub const BPF_OBJ_NAME_LEN = 16;

pub const Cmd = enum(u32) {
    map_create = 0,
    map_lookup_elem = 1,
    map_update_elem = 2,
    map_delete_elem = 3,
    map_get_next_key = 4,
    prog_load = 5,
    obj_pin = 6,
    obj_get = 7,
    prog_attach = 8,
    prog_detach = 9,
    raw_tracepoint_open = 17,
    btf_load = 18,
    link_create = 28,
    link_update = 29,
    link_detach = 34,
};

pub const MapType = enum(u32) {
    unspec = 0,
    hash = 1,
    array = 2,
};

pub const ProgType = enum(u32) {
    unspec = 0,
    tracepoint = 5,
    raw_tracepoint = 17,
    tracing = 26,
    lsm = 29,
};

pub const AttachType = enum(u32) {
    trace_raw_tp = 23,
    trace_fentry = 24,
    trace_fexit = 25,
    lsm_mac = 27,
    lsm_cgroup = 43,
};

pub const MapCreateAttr = extern struct {
    map_type: u32,
    key_size: u32,
    value_size: u32,
    max_entries: u32,
    map_flags: u32 = 0,
    inner_map_fd: u32 = 0,
    numa_node: u32 = 0,
    map_name: [BPF_OBJ_NAME_LEN]u8 = @splat(0),
    map_ifindex: u32 = 0,
    btf_fd: u32 = 0,
    btf_key_type_id: u32 = 0,
    btf_value_type_id: u32 = 0,
    btf_vmlinux_value_type_id: u32 = 0,
    map_extra: u64 = 0,
};

pub const MapElemAttr = extern struct {
    map_fd: u32,
    _pad: u32 = 0,
    key: u64,
    value_or_next_key: u64,
    flags: u64 = 0,
};

pub const ProgLoadAttr = extern struct {
    prog_type: u32,
    insn_cnt: u32,
    insns: u64,
    license: u64,
    log_level: u32 = 0,
    log_size: u32 = 0,
    log_buf: u64 = 0,
    kern_version: u32 = 0,
    prog_flags: u32 = 0,
    prog_name: [BPF_OBJ_NAME_LEN]u8 = @splat(0),
    prog_ifindex: u32 = 0,
    expected_attach_type: u32 = 0,
    prog_btf_fd: u32 = 0,
    func_info_rec_size: u32 = 0,
    func_info: u64 = 0,
    func_info_cnt: u32 = 0,
    line_info_rec_size: u32 = 0,
    line_info: u64 = 0,
    line_info_cnt: u32 = 0,
    attach_btf_id: u32 = 0,
    attach_prog_fd_or_btf_obj_fd: u32 = 0,
    core_relo_cnt: u32 = 0,
    fd_array: u64 = 0,
    core_relos: u64 = 0,
    core_relo_rec_size: u32 = 0,
    _pad_end: u32 = 0,
};

pub const ObjAttr = extern struct {
    pathname: u64,
    bpf_fd: u32 = 0,
    file_flags: u32 = 0,
};

pub const RawTracepointAttr = extern struct {
    name: u64,
    prog_fd: u32,
    _pad: u32 = 0,
};

pub const LinkCreateAttr = extern struct {
    prog_fd: u32,
    target_fd: u32 = 0,
    attach_type: u32,
    flags: u32 = 0,
    target_btf_id: u32 = 0,
    _pad: u32 = 0,
};

pub const BpfError = error{
    OperationNotPermitted,
    NoSuchEntry,
    BadFileDescriptor,
    OutOfMemory,
    PermissionDenied,
    InvalidArgument,
    SyscallFailed,
};

fn errnoToError(rc: usize) BpfError {
    const e = linux.errno(rc);
    return switch (e) {
        .PERM => error.OperationNotPermitted,
        .NOENT => error.NoSuchEntry,
        .BADF => error.BadFileDescriptor,
        .NOMEM => error.OutOfMemory,
        .ACCES => error.PermissionDenied,
        .INVAL => error.InvalidArgument,
        else => error.SyscallFailed,
    };
}

/// Raw `bpf(2)` syscall wrapper.
pub fn bpfSyscall(cmd: Cmd, attr: *const anyopaque, size: usize) BpfError!usize {
    const rc = linux.syscall3(
        .bpf,
        @intFromEnum(cmd),
        @intFromPtr(attr),
        size,
    );
    if (linux.errno(rc) != .SUCCESS) {
        return errnoToError(rc);
    }
    return rc;
}

pub fn copyObjName(name: []const u8) [BPF_OBJ_NAME_LEN]u8 {
    var out: [BPF_OBJ_NAME_LEN]u8 = @splat(0);
    const n = @min(name.len, BPF_OBJ_NAME_LEN - 1);
    @memcpy(out[0..n], name[0..n]);
    return out;
}

pub fn mapCreate(
    map_type: MapType,
    key_size: u32,
    value_size: u32,
    max_entries: u32,
    name: []const u8,
) BpfError!linux.fd_t {
    const attr = MapCreateAttr{
        .map_type = @intFromEnum(map_type),
        .key_size = key_size,
        .value_size = value_size,
        .max_entries = max_entries,
        .map_name = copyObjName(name),
    };
    const fd = try bpfSyscall(.map_create, &attr, @sizeOf(MapCreateAttr));
    return @intCast(fd);
}

pub fn mapUpdateElem(
    map_fd: linux.fd_t,
    key: *const anyopaque,
    value: *const anyopaque,
    flags: u64,
) BpfError!void {
    const attr = MapElemAttr{
        .map_fd = @intCast(map_fd),
        .key = @intFromPtr(key),
        .value_or_next_key = @intFromPtr(value),
        .flags = flags,
    };
    _ = try bpfSyscall(.map_update_elem, &attr, @sizeOf(MapElemAttr));
}

pub fn mapLookupElem(
    map_fd: linux.fd_t,
    key: *const anyopaque,
    value: *anyopaque,
) BpfError!void {
    const attr = MapElemAttr{
        .map_fd = @intCast(map_fd),
        .key = @intFromPtr(key),
        .value_or_next_key = @intFromPtr(value),
        .flags = 0,
    };
    _ = try bpfSyscall(.map_lookup_elem, &attr, @sizeOf(MapElemAttr));
}

pub fn mapDeleteElem(map_fd: linux.fd_t, key: *const anyopaque) BpfError!void {
    const attr = MapElemAttr{
        .map_fd = @intCast(map_fd),
        .key = @intFromPtr(key),
        .value_or_next_key = 0,
        .flags = 0,
    };
    _ = try bpfSyscall(.map_delete_elem, &attr, @sizeOf(MapElemAttr));
}

/// Load a `BPF_PROG_TYPE_LSM` program targeting `attach_btf_id` in vmlinux BTF.
pub fn progLoadLsm(
    insns: []const u64,
    license: [:0]const u8,
    prog_name: []const u8,
    attach_btf_id: u32,
    log_buf: ?[]u8,
) BpfError!linux.fd_t {
    var attr = ProgLoadAttr{
        .prog_type = @intFromEnum(ProgType.lsm),
        .insn_cnt = @intCast(insns.len),
        .insns = @intFromPtr(insns.ptr),
        .license = @intFromPtr(license.ptr),
        .prog_name = copyObjName(prog_name),
        .expected_attach_type = @intFromEnum(AttachType.lsm_mac),
        .attach_btf_id = attach_btf_id,
    };
    if (log_buf) |buf| {
        attr.log_level = 1;
        attr.log_size = @intCast(buf.len);
        attr.log_buf = @intFromPtr(buf.ptr);
    }
    const fd = try bpfSyscall(.prog_load, &attr, @sizeOf(ProgLoadAttr));
    return @intCast(fd);
}

/// Attach a loaded LSM program via `BPF_RAW_TRACEPOINT_OPEN` (classic LSM attach).
pub fn rawTracepointOpen(prog_fd: linux.fd_t, name: ?[:0]const u8) BpfError!linux.fd_t {
    const attr = RawTracepointAttr{
        .name = if (name) |n| @intFromPtr(n.ptr) else 0,
        .prog_fd = @intCast(prog_fd),
    };
    const fd = try bpfSyscall(.raw_tracepoint_open, &attr, @sizeOf(RawTracepointAttr));
    return @intCast(fd);
}

/// Attach a loaded LSM program via `BPF_LINK_CREATE` with `BPF_LSM_MAC`.
pub fn linkCreateLsm(prog_fd: linux.fd_t, target_btf_id: u32) BpfError!linux.fd_t {
    const attr = LinkCreateAttr{
        .prog_fd = @intCast(prog_fd),
        .attach_type = @intFromEnum(AttachType.lsm_mac),
        .target_btf_id = target_btf_id,
    };
    const fd = try bpfSyscall(.link_create, &attr, @sizeOf(LinkCreateAttr));
    return @intCast(fd);
}

pub fn objPin(path: [:0]const u8, bpf_fd: linux.fd_t) BpfError!void {
    const attr = ObjAttr{
        .pathname = @intFromPtr(path.ptr),
        .bpf_fd = @intCast(bpf_fd),
    };
    _ = try bpfSyscall(.obj_pin, &attr, @sizeOf(ObjAttr));
}

pub fn objGet(path: [:0]const u8) BpfError!linux.fd_t {
    const attr = ObjAttr{
        .pathname = @intFromPtr(path.ptr),
    };
    const fd = try bpfSyscall(.obj_get, &attr, @sizeOf(ObjAttr));
    return @intCast(fd);
}

test "bpf_attr field offsets match linux/bpf.h ABI" {
    try std.testing.expectEqual(@as(usize, 28), @offsetOf(MapCreateAttr, "map_name"));
    try std.testing.expectEqual(@as(usize, 64), @offsetOf(MapCreateAttr, "map_extra"));
    try std.testing.expectEqual(@as(usize, 8), @offsetOf(MapElemAttr, "key"));
    try std.testing.expectEqual(@as(usize, 16), @offsetOf(MapElemAttr, "value_or_next_key"));
    try std.testing.expectEqual(@as(usize, 24), @offsetOf(MapElemAttr, "flags"));
    try std.testing.expectEqual(@as(usize, 48), @offsetOf(ProgLoadAttr, "prog_name"));
    try std.testing.expectEqual(@as(usize, 68), @offsetOf(ProgLoadAttr, "expected_attach_type"));
    try std.testing.expectEqual(@as(usize, 108), @offsetOf(ProgLoadAttr, "attach_btf_id"));
    try std.testing.expectEqual(@as(usize, 8), @offsetOf(RawTracepointAttr, "prog_fd"));
    try std.testing.expectEqual(@as(usize, 8), @offsetOf(LinkCreateAttr, "attach_type"));
    try std.testing.expectEqual(@as(usize, 16), @offsetOf(LinkCreateAttr, "target_btf_id"));
}

test "copyObjName truncates and NUL-terminates" {
    const short = copyObjName("policy_map");
    try std.testing.expectEqualStrings("policy_map", std.mem.sliceTo(&short, 0));

    const long = copyObjName("this_name_is_longer_than_15_bytes");
    try std.testing.expectEqual(@as(u8, 0), long[BPF_OBJ_NAME_LEN - 1]);
    try std.testing.expectEqual(@as(usize, 15), std.mem.sliceTo(&long, 0).len);
}
