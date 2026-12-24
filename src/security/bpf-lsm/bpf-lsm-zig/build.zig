const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    // 1. Standalone userspace helper binary (zero libbpf/libelf dependency)
    const exe_mod = b.createModule(.{
        .root_source_file = b.path("src/main.zig"),
        .target = target,
        .optimize = optimize,
    });

    const exe = b.addExecutable(.{
        .name = "phantom-bpf-helper",
        .root_module = exe_mod,
    });
    b.installArtifact(exe);

    const run_cmd = b.addRunArtifact(exe);
    run_cmd.step.dependOn(b.getInstallStep());
    const run_step = b.step("run", "Run phantom-bpf-helper");
    run_step.dependOn(&run_cmd.step);

    // 2. Freestanding eBPF LSM object compiled via `zig cc -target bpfel-freestanding`
    const bpf_cc = b.addSystemCommand(&.{
        b.graph.zig_exe,
        "cc",
        "-target",
        "bpfel-freestanding",
        "-O2",
        "-g",
        "-c",
    });
    bpf_cc.addFileArg(b.path("bpf/phantom_lsm.bpf.c"));
    bpf_cc.addArg("-o");
    const bpf_obj = bpf_cc.addOutputFileArg("phantom_lsm.bpf.o");

    const install_bpf = b.addInstallFile(bpf_obj, "lib/phantom_lsm.bpf.o");
    b.getInstallStep().dependOn(&install_bpf.step);

    // 3. Unit tests (pure-Zig BTF parser, bpf_attr ABI layout, status parsers)
    const test_step = b.step("test", "Run unit tests");
    const test_mod = b.createModule(.{
        .root_source_file = b.path("src/main.zig"),
        .target = target,
        .optimize = optimize,
    });
    const tests = b.addTest(.{
        .root_module = test_mod,
    });
    const run_tests = b.addRunArtifact(tests);
    test_step.dependOn(&run_tests.step);
}
