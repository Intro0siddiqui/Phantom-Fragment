//! Pure-Zig BTF (BPF Type Format) parser for `/sys/kernel/btf/vmlinux`.
//!
//! Resolves `BTF_KIND_FUNC` type IDs for `bpf_lsm_<hook>` symbols required by
//! `BPF_PROG_TYPE_LSM` (`prog_load.attach_btf_id`) with zero external deps.

const std = @import("std");

pub const btf_magic: u16 = 0xeb9f;
pub const btf_version: u8 = 1;

pub const Header = extern struct {
    magic: u16,
    version: u8,
    flags: u8,
    hdr_len: u32,
    type_off: u32,
    type_len: u32,
    str_off: u32,
    str_len: u32,
};

pub const Type = extern struct {
    name_off: u32,
    info: u32,
    size_or_type: u32,

    pub inline fn kind(self: Type) u5 {
        return @intCast((self.info >> 24) & 0x1f);
    }

    pub inline fn vlen(self: Type) u16 {
        return @intCast(self.info & 0xffff);
    }

    pub inline fn kflag(self: Type) bool {
        return (self.info >> 31) != 0;
    }
};

pub const Kind = enum(u5) {
    unkn = 0,
    int = 1,
    ptr = 2,
    array = 3,
    @"struct" = 4,
    @"union" = 5,
    @"enum" = 6,
    fwd = 7,
    typedef = 8,
    @"volatile" = 9,
    @"const" = 10,
    restrict = 11,
    func = 12,
    func_proto = 13,
    @"var" = 14,
    datasec = 15,
    float = 16,
    decl_tag = 17,
    type_tag = 18,
    enum64 = 19,
    _,
};

pub const ParseError = error{
    TruncatedHeader,
    InvalidMagic,
    UnsupportedVersion,
    InvalidOffsets,
    TruncatedType,
    InvalidStringOffset,
    HookNameTooLong,
};

pub const ParsedHeader = struct {
    header: Header,
    types: []const u8,
    strings: []const u8,
};

/// Validate and slice a BTF blob into its type and string sections.
pub fn parseHeader(data: []const u8) ParseError!ParsedHeader {
    if (data.len < @sizeOf(Header)) return error.TruncatedHeader;

    const hdr = std.mem.bytesToValue(Header, data[0..@sizeOf(Header)]);
    if (hdr.magic != btf_magic) return error.InvalidMagic;
    if (hdr.version != btf_version) return error.UnsupportedVersion;
    if (hdr.hdr_len < @sizeOf(Header) or hdr.hdr_len > data.len) return error.InvalidOffsets;

    const base: usize = hdr.hdr_len;
    const type_start = std.math.add(usize, base, hdr.type_off) catch return error.InvalidOffsets;
    const type_end = std.math.add(usize, type_start, hdr.type_len) catch return error.InvalidOffsets;
    const str_start = std.math.add(usize, base, hdr.str_off) catch return error.InvalidOffsets;
    const str_end = std.math.add(usize, str_start, hdr.str_len) catch return error.InvalidOffsets;

    if (type_end > data.len or str_end > data.len) return error.InvalidOffsets;

    return .{
        .header = hdr,
        .types = data[type_start..type_end],
        .strings = data[str_start..str_end],
    };
}

/// Number of trailing payload bytes immediately following `struct btf_type`.
pub fn extraBytes(kind_val: u5, vlen_val: u16) usize {
    const v: usize = vlen_val;
    return switch (@as(Kind, @enumFromInt(kind_val))) {
        .int => 4, // u32 encoding
        .array => 12, // struct btf_array
        .@"struct", .@"union" => v * 12, // struct btf_member
        .@"enum" => v * 8, // struct btf_enum
        .func_proto => v * 8, // struct btf_param
        .@"var" => 4, // struct btf_var
        .datasec => v * 12, // struct btf_var_secinfo
        .decl_tag => 4, // struct btf_decl_tag
        .enum64 => v * 12, // struct btf_enum64
        else => 0,
    };
}

/// Look up a NUL-terminated string inside the BTF string section.
pub fn getString(strings: []const u8, off: u32) ParseError![]const u8 {
    if (off >= strings.len) return error.InvalidStringOffset;
    const tail = strings[off..];
    const end = std.mem.indexOfScalar(u8, tail, 0) orelse return error.InvalidStringOffset;
    return tail[0..end];
}

/// Find the 1-based BTF type ID of a `BTF_KIND_FUNC` matching `target_name`.
pub fn findFuncId(data: []const u8, target_name: []const u8) ParseError!?u32 {
    const parsed = try parseHeader(data);
    var pos: usize = 0;
    var type_id: u32 = 1; // BTF type ID 0 is reserved for void.

    while (pos < parsed.types.len) {
        if (parsed.types.len - pos < @sizeOf(Type)) return error.TruncatedType;

        const t = std.mem.bytesToValue(Type, parsed.types[pos .. pos + @sizeOf(Type)]);
        pos += @sizeOf(Type);

        if (t.kind() == @intFromEnum(Kind.func)) {
            const name = try getString(parsed.strings, t.name_off);
            if (std.mem.eql(u8, name, target_name)) {
                return type_id;
            }
        }

        const extra = extraBytes(t.kind(), t.vlen());
        if (parsed.types.len - pos < extra) return error.TruncatedType;
        pos += extra;
        type_id += 1;
    }

    return null;
}

/// Resolve the BTF type ID for an LSM hook name (e.g. `"file_open"` -> `"bpf_lsm_file_open"`).
pub fn findLsmHookId(data: []const u8, hook: []const u8) ParseError!?u32 {
    const prefix = "bpf_lsm_";
    if (std.mem.startsWith(u8, hook, prefix)) {
        return findFuncId(data, hook);
    }
    var buf: [128]u8 = undefined;
    if (prefix.len + hook.len > buf.len) return error.HookNameTooLong;
    @memcpy(buf[0..prefix.len], prefix);
    @memcpy(buf[prefix.len .. prefix.len + hook.len], hook);
    return findFuncId(data, buf[0 .. prefix.len + hook.len]);
}

/// Count all `BTF_KIND_FUNC` entries in a BTF blob (useful for diagnostics).
pub fn countFuncs(data: []const u8) ParseError!u32 {
    const parsed = try parseHeader(data);
    var pos: usize = 0;
    var count: u32 = 0;

    while (pos < parsed.types.len) {
        if (parsed.types.len - pos < @sizeOf(Type)) return error.TruncatedType;
        const t = std.mem.bytesToValue(Type, parsed.types[pos .. pos + @sizeOf(Type)]);
        pos += @sizeOf(Type);
        if (t.kind() == @intFromEnum(Kind.func)) count += 1;
        const extra = extraBytes(t.kind(), t.vlen());
        if (parsed.types.len - pos < extra) return error.TruncatedType;
        pos += extra;
    }

    return count;
}

// ============================================================================
// Tests (synthetic BTF buffers)
// ============================================================================

fn appendType(list: *std.ArrayList(u8), alloc: std.mem.Allocator, t: Type, extra: []const u8) !void {
    try list.appendSlice(alloc, std.mem.asBytes(&t));
    if (extra.len > 0) try list.appendSlice(alloc, extra);
}

fn buildSyntheticBtf(alloc: std.mem.Allocator) ![]u8 {
    // String table: "\0int\0bpf_lsm_file_open\0bpf_lsm_bprm_check_security\0"
    const strs = "\x00int\x00bpf_lsm_file_open\x00bpf_lsm_bprm_check_security\x00";
    const off_int: u32 = 1;
    const off_file_open: u32 = 5;
    const off_bprm: u32 = 23;

    var types: std.ArrayList(u8) = .empty;
    defer types.deinit(alloc);

    // Type ID 1: BTF_KIND_INT ("int", 4-byte encoding payload)
    try appendType(&types, alloc, .{
        .name_off = off_int,
        .info = (@as(u32, @intFromEnum(Kind.int)) << 24),
        .size_or_type = 4,
    }, &[_]u8{ 0x20, 0x00, 0x00, 0x01 });

    // Type ID 2: BTF_KIND_PTR -> void (no extra bytes)
    try appendType(&types, alloc, .{
        .name_off = 0,
        .info = (@as(u32, @intFromEnum(Kind.ptr)) << 24),
        .size_or_type = 0,
    }, &.{});

    // Type ID 3: BTF_KIND_FUNC_PROTO (vlen=1 -> 8-byte btf_param)
    try appendType(&types, alloc, .{
        .name_off = 0,
        .info = (@as(u32, @intFromEnum(Kind.func_proto)) << 24) | 1,
        .size_or_type = 1,
    }, &[_]u8{ 0, 0, 0, 0, 2, 0, 0, 0 });

    // Type ID 4: BTF_KIND_FUNC ("bpf_lsm_file_open")
    try appendType(&types, alloc, .{
        .name_off = off_file_open,
        .info = (@as(u32, @intFromEnum(Kind.func)) << 24) | 1, // GLOBAL
        .size_or_type = 3,
    }, &.{});

    // Type ID 5: BTF_KIND_STRUCT (vlen=1 -> 12-byte btf_member)
    try appendType(&types, alloc, .{
        .name_off = 0,
        .info = (@as(u32, @intFromEnum(Kind.@"struct")) << 24) | 1,
        .size_or_type = 8,
    }, &[_]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 });

    // Type ID 6: BTF_KIND_FUNC ("bpf_lsm_bprm_check_security")
    try appendType(&types, alloc, .{
        .name_off = off_bprm,
        .info = (@as(u32, @intFromEnum(Kind.func)) << 24) | 1,
        .size_or_type = 3,
    }, &.{});

    const hdr = Header{
        .magic = btf_magic,
        .version = btf_version,
        .flags = 0,
        .hdr_len = @sizeOf(Header),
        .type_off = 0,
        .type_len = @intCast(types.items.len),
        .str_off = @intCast(types.items.len),
        .str_len = @intCast(strs.len),
    };

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(alloc);
    try out.appendSlice(alloc, std.mem.asBytes(&hdr));
    try out.appendSlice(alloc, types.items);
    try out.appendSlice(alloc, strs);
    return out.toOwnedSlice(alloc);
}

test "synthetic BTF resolves LSM func IDs" {
    const alloc = std.testing.allocator;
    const blob = try buildSyntheticBtf(alloc);
    defer alloc.free(blob);

    try std.testing.expectEqual(@as(?u32, 4), try findLsmHookId(blob, "file_open"));
    try std.testing.expectEqual(@as(?u32, 4), try findFuncId(blob, "bpf_lsm_file_open"));
    try std.testing.expectEqual(@as(?u32, 6), try findLsmHookId(blob, "bprm_check_security"));
    try std.testing.expectEqual(@as(?u32, 6), try findLsmHookId(blob, "bpf_lsm_bprm_check_security"));
    try std.testing.expectEqual(@as(?u32, null), try findLsmHookId(blob, "sb_mount"));
    try std.testing.expectEqual(@as(u32, 2), try countFuncs(blob));
}

test "synthetic BTF rejects invalid magic and truncated buffers" {
    try std.testing.expectError(error.TruncatedHeader, parseHeader(&[_]u8{ 0x9f, 0xeb }));

    var bad_hdr = Header{
        .magic = 0x1234,
        .version = btf_version,
        .flags = 0,
        .hdr_len = @sizeOf(Header),
        .type_off = 0,
        .type_len = 0,
        .str_off = 0,
        .str_len = 0,
    };
    try std.testing.expectError(error.InvalidMagic, parseHeader(std.mem.asBytes(&bad_hdr)));

    bad_hdr.magic = btf_magic;
    bad_hdr.type_len = 100;
    try std.testing.expectError(error.InvalidOffsets, parseHeader(std.mem.asBytes(&bad_hdr)));
}

test "BTF header and type struct sizes match linux/btf.h" {
    try std.testing.expectEqual(@as(usize, 24), @sizeOf(Header));
    try std.testing.expectEqual(@as(usize, 12), @sizeOf(Type));
}
