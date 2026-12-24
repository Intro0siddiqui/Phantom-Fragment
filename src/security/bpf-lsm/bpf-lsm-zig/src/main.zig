//! phantom-bpf-helper: standalone Zig eBPF-LSM helper for Phantom Fragment.
//!
//! Zero external dependencies (no libbpf / libelf). Uses Linux `bpf(2)` syscalls
//! directly and a pure-Zig `/sys/kernel/btf/vmlinux` parser.

const std = @import("std");
const bpf = @import("bpf.zig");
const btf = @import("btf.zig");

const lsm_path = "/sys/kernel/security/lsm";
const btf_path = "/sys/kernel/btf/vmlinux";
const bpffs_path = "/sys/fs/bpf";
const osrelease_path = "/proc/sys/kernel/osrelease";
const status_path = "/proc/self/status";

// Linux capability bit numbers (include/uapi/linux/capability.h)
const cap_sys_admin_bit: u6 = 21;
const cap_bpf_bit: u6 = 39;

pub const StatusReport = struct {
    kernel_release: []const u8,
    kernel_bpf_lsm_version_ok: bool,
    lsm_list: []const u8,
    lsm_bpf_enabled: bool,
    btf_vmlinux_present: bool,
    btf_vmlinux_size: u64,
    bpffs_present: bool,
    euid: u32,
    cap_bpf: bool,
    cap_sys_admin: bool,
    ready: bool,
};

fn readSmallFile(io: std.Io, alloc: std.mem.Allocator, path: []const u8, max_bytes: usize) ![]u8 {
    const file = try std.Io.Dir.openFile(.cwd(), io, path, .{});
    defer file.close(io);

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(alloc);

    var chunk: [4096]u8 = undefined;
    var reader = file.readerStreaming(io, &chunk);
    var scratch: [4096]u8 = undefined;
    while (out.items.len < max_bytes) {
        const remain = @min(scratch.len, max_bytes - out.items.len);
        const n = reader.interface.readSliceShort(scratch[0..remain]) catch |err| switch (err) {
            error.ReadFailed => return err,
        };
        if (n == 0) break;
        try out.appendSlice(alloc, scratch[0..n]);
    }
    return out.toOwnedSlice(alloc);
}

fn pathExists(io: std.Io, path: []const u8) bool {
    std.Io.Dir.access(.cwd(), io, path, .{}) catch return false;
    return true;
}

fn fileSize(io: std.Io, path: []const u8) ?u64 {
    const stat = std.Io.Dir.statFile(.cwd(), io, path, .{}) catch return null;
    return stat.size;
}

pub fn parseKernelVersionOk(release: []const u8) bool {
    const trimmed = std.mem.trim(u8, release, " \t\r\n");
    var it = std.mem.splitScalar(u8, trimmed, '.');
    const major_str = it.next() orelse return false;
    const minor_str = it.next() orelse return false;
    const major = std.fmt.parseInt(u32, major_str, 10) catch return false;
    const minor = std.fmt.parseInt(u32, minor_str, 10) catch return false;
    return major > 5 or (major == 5 and minor >= 7);
}

pub fn lsmContainsBpf(lsm_list: []const u8) bool {
    const trimmed = std.mem.trim(u8, lsm_list, " \t\r\n");
    var it = std.mem.splitScalar(u8, trimmed, ',');
    while (it.next()) |entry| {
        if (std.mem.eql(u8, entry, "bpf")) return true;
    }
    return false;
}

pub fn parseCapEff(status_content: []const u8) u64 {
    var it = std.mem.splitScalar(u8, status_content, '\n');
    while (it.next()) |line| {
        if (std.mem.startsWith(u8, line, "CapEff:")) {
            const val = std.mem.trim(u8, line["CapEff:".len..], " \t\r");
            return std.fmt.parseInt(u64, val, 16) catch 0;
        }
    }
    return 0;
}

fn gatherStatus(io: std.Io, alloc: std.mem.Allocator) StatusReport {
    const release = readSmallFile(io, alloc, osrelease_path, 256) catch "";
    const release_trimmed = std.mem.trim(u8, release, " \t\r\n");

    const lsm_raw = readSmallFile(io, alloc, lsm_path, 1024) catch "";
    const lsm_trimmed = std.mem.trim(u8, lsm_raw, " \t\r\n");

    const btf_sz = fileSize(io, btf_path);
    const bpffs_ok = pathExists(io, bpffs_path);

    const status_raw = readSmallFile(io, alloc, status_path, 8192) catch "";
    const cap_eff = parseCapEff(status_raw);
    const euid = std.os.linux.geteuid();
    const has_cap_bpf = ((cap_eff >> cap_bpf_bit) & 1) == 1 or euid == 0;
    const has_cap_sys_admin = ((cap_eff >> cap_sys_admin_bit) & 1) == 1 or euid == 0;

    const ver_ok = parseKernelVersionOk(release_trimmed);
    const lsm_bpf = lsmContainsBpf(lsm_trimmed);
    const btf_present = btf_sz != null;
    const ready = ver_ok and lsm_bpf and btf_present and (has_cap_bpf or has_cap_sys_admin);

    return .{
        .kernel_release = release_trimmed,
        .kernel_bpf_lsm_version_ok = ver_ok,
        .lsm_list = lsm_trimmed,
        .lsm_bpf_enabled = lsm_bpf,
        .btf_vmlinux_present = btf_present,
        .btf_vmlinux_size = btf_sz orelse 0,
        .bpffs_present = bpffs_ok,
        .euid = euid,
        .cap_bpf = has_cap_bpf,
        .cap_sys_admin = has_cap_sys_admin,
        .ready = ready,
    };
}

fn printStatus(w: *std.Io.Writer, report: StatusReport, as_json: bool) !void {
    if (as_json) {
        try w.print(
            "{{\"kernel\":\"{s}\",\"kernel_ok\":{},\"lsm_list\":\"{s}\",\"lsm_bpf\":{},\"btf_vmlinux\":{},\"btf_size\":{d},\"bpffs\":{},\"euid\":{d},\"cap_bpf\":{},\"cap_sys_admin\":{},\"ready\":{}}}\n",
            .{
                report.kernel_release,
                report.kernel_bpf_lsm_version_ok,
                report.lsm_list,
                report.lsm_bpf_enabled,
                report.btf_vmlinux_present,
                report.btf_vmlinux_size,
                report.bpffs_present,
                report.euid,
                report.cap_bpf,
                report.cap_sys_admin,
                report.ready,
            },
        );
    } else {
        try w.print("kernel:        {s} (bpf-lsm >= 5.7: {})\n", .{
            if (report.kernel_release.len > 0) report.kernel_release else "unknown",
            report.kernel_bpf_lsm_version_ok,
        });
        try w.print("lsm:           {s} (bpf enabled: {})\n", .{
            if (report.lsm_list.len > 0) report.lsm_list else "unavailable",
            report.lsm_bpf_enabled,
        });
        try w.print("btf vmlinux:   {} ({d} bytes)\n", .{
            report.btf_vmlinux_present,
            report.btf_vmlinux_size,
        });
        try w.print("bpffs:         {}\n", .{report.bpffs_present});
        try w.print("euid:          {d}\n", .{report.euid});
        try w.print("cap_bpf:       {}\n", .{report.cap_bpf});
        try w.print("cap_sys_admin: {}\n", .{report.cap_sys_admin});
        try w.print("ready:         {}\n", .{report.ready});
    }
}

fn cmdResolve(io: std.Io, alloc: std.mem.Allocator, w: *std.Io.Writer, hook: []const u8) !u8 {
    const data = readSmallFile(io, alloc, btf_path, 32 * 1024 * 1024) catch |err| {
        try w.print("error: failed to read {s}: {s}\n", .{ btf_path, @errorName(err) });
        return 1;
    };
    defer alloc.free(data);

    const id = btf.findLsmHookId(data, hook) catch |err| {
        try w.print("error: failed to parse BTF: {s}\n", .{@errorName(err) });
        return 1;
    };
    if (id) |found_id| {
        try w.print("{s}: btf_id={d}\n", .{ hook, found_id });
        return 0;
    } else {
        try w.print("not found: bpf_lsm_{s}\n", .{hook});
        return 1;
    }
}

fn dupeZ(alloc: std.mem.Allocator, s: []const u8) ![:0]u8 {
    const buf = try alloc.alloc(u8, s.len + 1);
    @memcpy(buf[0..s.len], s);
    buf[s.len] = 0;
    return buf[0..s.len :0];
}

fn cmdPolicySet(alloc: std.mem.Allocator, w: *std.Io.Writer, pin_path: []const u8, pid_str: []const u8, mode_str: []const u8) !u8 {
    const pin_z = try dupeZ(alloc, pin_path);
    defer alloc.free(pin_z.ptr[0 .. pin_z.len + 1]);
    const pid = std.fmt.parseInt(u32, pid_str, 10) catch {
        try w.print("error: invalid pid '{s}'\n", .{pid_str});
        return 1;
    };
    const mode = std.fmt.parseInt(u32, mode_str, 10) catch {
        try w.print("error: invalid mode '{s}' (0=allow, 1=strict)\n", .{mode_str});
        return 1;
    };
    const fd = bpf.objGet(pin_z) catch |err| {
        try w.print("error: BPF_OBJ_GET({s}) failed: {s}\n", .{ pin_path, @errorName(err) });
        return 1;
    };
    defer _ = std.os.linux.close(fd);
    bpf.mapUpdateElem(fd, &pid, &mode, 0) catch |err| {
        try w.print("error: BPF_MAP_UPDATE_ELEM failed: {s}\n", .{@errorName(err) });
        return 1;
    };
    try w.print("ok: pid={d} mode={d}\n", .{ pid, mode });
    return 0;
}

fn cmdPolicyDel(alloc: std.mem.Allocator, w: *std.Io.Writer, pin_path: []const u8, pid_str: []const u8) !u8 {
    const pin_z = try dupeZ(alloc, pin_path);
    defer alloc.free(pin_z.ptr[0 .. pin_z.len + 1]);
    const pid = std.fmt.parseInt(u32, pid_str, 10) catch {
        try w.print("error: invalid pid '{s}'\n", .{pid_str});
        return 1;
    };
    const fd = bpf.objGet(pin_z) catch |err| {
        try w.print("error: BPF_OBJ_GET({s}) failed: {s}\n", .{ pin_path, @errorName(err) });
        return 1;
    };
    defer _ = std.os.linux.close(fd);
    bpf.mapDeleteElem(fd, &pid) catch |err| {
        try w.print("error: BPF_MAP_DELETE_ELEM failed: {s}\n", .{@errorName(err) });
        return 1;
    };
    try w.print("ok: deleted pid={d}\n", .{pid});
    return 0;
}

fn printUsage(w: *std.Io.Writer) !void {
    try w.writeAll(
        \\phantom-bpf-helper - standalone Zig eBPF-LSM helper for Phantom Fragment
        \\
        \\Usage:
        \\  phantom-bpf-helper status [--json]
        \\  phantom-bpf-helper check  [--json]
        \\  phantom-bpf-helper resolve <hook>
        \\  phantom-bpf-helper policy-set <pin_path> <pid> <mode>
        \\  phantom-bpf-helper policy-del <pin_path> <pid>
        \\  phantom-bpf-helper help
        \\
    );
}

pub fn main(init: std.process.Init) !u8 {
    const io = init.io;
    const alloc = init.gpa;

    var stdout_buf: [4096]u8 = undefined;
    var stdout_writer = std.Io.File.stdout().writer(io, &stdout_buf);
    const w = &stdout_writer.interface;
    defer w.flush() catch {};

    var args_it = try init.minimal.args.iterateAllocator(alloc);
    defer args_it.deinit();
    _ = args_it.next(); // argv[0]

    const cmd = args_it.next() orelse "status";

    if (std.mem.eql(u8, cmd, "status") or std.mem.eql(u8, cmd, "check")) {
        var as_json = false;
        while (args_it.next()) |arg| {
            if (std.mem.eql(u8, arg, "--json")) as_json = true;
        }
        var arena = std.heap.ArenaAllocator.init(alloc);
        defer arena.deinit();
        const report = gatherStatus(io, arena.allocator());
        try printStatus(w, report, as_json);
        return 0;
    } else if (std.mem.eql(u8, cmd, "resolve")) {
        const hook = args_it.next() orelse {
            try w.writeAll("error: missing <hook> argument\n");
            return 1;
        };
        return cmdResolve(io, alloc, w, hook);
    } else if (std.mem.eql(u8, cmd, "policy-set")) {
        const pin_path = args_it.next() orelse {
            try w.writeAll("error: usage: policy-set <pin_path> <pid> <mode>\n");
            return 1;
        };
        const pid_str = args_it.next() orelse {
            try w.writeAll("error: usage: policy-set <pin_path> <pid> <mode>\n");
            return 1;
        };
        const mode_str = args_it.next() orelse {
            try w.writeAll("error: usage: policy-set <pin_path> <pid> <mode>\n");
            return 1;
        };
        return cmdPolicySet(alloc, w, pin_path, pid_str, mode_str);
    } else if (std.mem.eql(u8, cmd, "policy-del")) {
        const pin_path = args_it.next() orelse {
            try w.writeAll("error: usage: policy-del <pin_path> <pid>\n");
            return 1;
        };
        const pid_str = args_it.next() orelse {
            try w.writeAll("error: usage: policy-del <pin_path> <pid>\n");
            return 1;
        };
        return cmdPolicyDel(alloc, w, pin_path, pid_str);
    } else if (std.mem.eql(u8, cmd, "help") or std.mem.eql(u8, cmd, "--help") or std.mem.eql(u8, cmd, "-h")) {
        try printUsage(w);
        return 0;
    } else {
        try w.print("error: unknown command '{s}'\n", .{cmd});
        try printUsage(w);
        return 1;
    }
}

test "parseKernelVersionOk" {
    try std.testing.expect(parseKernelVersionOk("6.12.105+"));
    try std.testing.expect(parseKernelVersionOk("5.7.0"));
    try std.testing.expect(parseKernelVersionOk("5.15.0-100-generic"));
    try std.testing.expect(!parseKernelVersionOk("5.6.19"));
    try std.testing.expect(!parseKernelVersionOk("4.19.0"));
    try std.testing.expect(!parseKernelVersionOk("invalid"));
}

test "lsmContainsBpf" {
    try std.testing.expect(lsmContainsBpf("lockdown,capability,yama,apparmor,bpf\n"));
    try std.testing.expect(lsmContainsBpf("bpf"));
    try std.testing.expect(!lsmContainsBpf("lockdown,capability,yama,apparmor"));
    try std.testing.expect(!lsmContainsBpf("bpflsm"));
}

test "parseCapEff" {
    const sample =
        "Name:\tphantom\n" ++
        "CapPrm:\t0000008000200000\n" ++
        "CapEff:\t0000008000200000\n";
    const mask = parseCapEff(sample);
    try std.testing.expect(((mask >> cap_sys_admin_bit) & 1) == 1);
    try std.testing.expect(((mask >> cap_bpf_bit) & 1) == 1);
}

test {
    _ = btf;
    _ = bpf;
}
