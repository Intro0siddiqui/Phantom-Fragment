// Freestanding x86_64 PIC restorer blob for Phantom Fragment (src/core/checkpoint-rs).
// Phase 2 multi-thread restore architecture.
// Build: zig build-obj -target x86_64-freestanding -O ReleaseSmall -fPIC -fno-stack-check -fno-stack-protector restorer.zig
//        ld -T restorer.ld --oformat=elf64-x86-64 -o restorer.elf restorer.o
//        objcopy -O binary restorer.elf restorer.bin
//
// Entry point `_start(args: *const RestorerArgs)` is guaranteed at byte offset 0.

// ---------------------------------------------------------------------------
// Shared ABI Contract (exact x86_64 Linux extern structs)
// ---------------------------------------------------------------------------

pub const RESTORER_MAGIC: u64 = 0x5046_5245_5354_5231; // "PFRESTR1"

pub const KernelSigAction = extern struct {
    sa_handler: u64,
    sa_flags: u64,
    sa_restorer: u64,
    sa_mask: u64,
};

pub const KernelSigAltStack = extern struct {
    ss_sp: u64,
    ss_flags: i32,
    _pad: u32,
    ss_size: u64,
};

pub const KernelITimerVal = extern struct {
    it_interval_sec: i64,
    it_interval_usec: i64,
    it_value_sec: i64,
    it_value_usec: i64,
};

pub const RestorerUnmap = extern struct {
    start: u64,
    len: u64,
};

pub const VMA_FLAG_ANON: u32 = 1 << 0;
pub const VMA_FLAG_FILE: u32 = 1 << 1;
pub const VMA_FLAG_VDSO: u32 = 1 << 2;
pub const VMA_FLAG_VVAR: u32 = 1 << 3;
pub const VMA_FLAG_SHARED: u32 = 1 << 4;
pub const VMA_FLAG_HAS_PAGES: u32 = 1 << 5;

pub const RestorerVma = extern struct {
    start: u64,
    len: u64,
    prot: u32,
    flags: u32,
    file_fd: i32,
    _pad: u32,
    file_offset: u64,
    pages_img_offset: u64,
};

pub const RestorerPageRun = extern struct {
    dest_addr: u64,
    len: u64,
    img_offset: u64,
};

pub const RestorerRegs = extern struct {
    r15: u64,
    r14: u64,
    r13: u64,
    r12: u64,
    rbp: u64,
    rbx: u64,
    r11: u64,
    r10: u64,
    r9: u64,
    r8: u64,
    rax: u64,
    rcx: u64,
    rdx: u64,
    rsi: u64,
    rdi: u64,
    orig_rax: u64,
    rip: u64,
    cs: u64,
    eflags: u64,
    rsp: u64,
    ss: u64,
    fs_base: u64,
    gs_base: u64,
    ds: u64,
    es: u64,
    fs: u64,
    gs: u64,
};

pub const RestorerThread = extern struct {
    regs: RestorerRegs,
    sigmask: u64,
    fs_base: u64,
    gs_base: u64,
    xstate_ptr: u64,
    xstate_len: u32,
    _pad: u32,
    sigframe_scratch: u64,
    worker_stack_top: u64,
    clear_child_tid: u64,
};

pub const RestorerArgs = extern struct {
    magic: u64,
    pages_fd: i32,
    unmap_count: u32,
    vma_count: u32,
    page_run_count: u32,
    unmaps_ptr: u64,
    vmas_ptr: u64,
    page_runs_ptr: u64,
    cur_vdso_addr: u64,
    cur_vdso_len: u64,
    saved_vdso_addr: u64,
    cur_vvar_addr: u64,
    cur_vvar_len: u64,
    saved_vvar_addr: u64,
    regs: RestorerRegs,
    sigmask: u64,
    sigactions: [64]KernelSigAction,
    altstack: KernelSigAltStack,
    itimers: [3]KernelITimerVal,
    xstate_ptr: u64,
    xstate_len: u32,
    close_fds_count: u32,
    close_fds_ptr: u64,
    sigframe_scratch: u64,
    // Phase 2 multi-thread additions:
    worker_count: u32,
    _mt_pad: u32,
    workers_ptr: u64,
    barrier_ptr: u64,
    // Phase 4 sandbox re-confinement additions (+40 B -> 2584 B):
    sandbox_flags: u32,
    landlock_fd: i32,
    seccomp_prog_ptr: u64,
    seccomp_flags: u32,
    _sb_pad: u32,
    cap_bset_drop_mask: u64,
    capset_data_ptr: u64,
};

const SANDBOX_FLAG_NO_NEW_PRIVS: u32 = 1 << 0;
const SANDBOX_FLAG_CAPSET_ZERO: u32 = 1 << 1;

const KernelCapHeader = extern struct {
    version: u32,
    pid: i32,
};

const KernelCapData = extern struct {
    effective: u32,
    permitted: u32,
    inheritable: u32,
};

// ---------------------------------------------------------------------------
// Verified Linux x86_64 ucontext_t / sigcontext / _fpstate_64 layout
// (verified against /usr/include/x86_64-linux-gnu/sys/ucontext.h and
//  /usr/include/x86_64-linux-gnu/asm/sigcontext.h)
// ---------------------------------------------------------------------------

const UCONTEXT_SIZE: usize = 968; // 0x3c8
const UC_FLAGS_OFF: usize = 0; // 0x000
const UC_MCONTEXT_OFF: usize = 40; // 0x028
const UC_SIGMASK_OFF: usize = 296; // 0x128

const SC_R8_OFF: usize = UC_MCONTEXT_OFF + 0; // 40  (0x028)
const SC_R9_OFF: usize = UC_MCONTEXT_OFF + 8; // 48  (0x030)
const SC_R10_OFF: usize = UC_MCONTEXT_OFF + 16; // 56  (0x038)
const SC_R11_OFF: usize = UC_MCONTEXT_OFF + 24; // 64  (0x040)
const SC_R12_OFF: usize = UC_MCONTEXT_OFF + 32; // 72  (0x048)
const SC_R13_OFF: usize = UC_MCONTEXT_OFF + 40; // 80  (0x050)
const SC_R14_OFF: usize = UC_MCONTEXT_OFF + 48; // 88  (0x058)
const SC_R15_OFF: usize = UC_MCONTEXT_OFF + 56; // 96  (0x060)
const SC_RDI_OFF: usize = UC_MCONTEXT_OFF + 64; // 104 (0x068)
const SC_RSI_OFF: usize = UC_MCONTEXT_OFF + 72; // 112 (0x070)
const SC_RBP_OFF: usize = UC_MCONTEXT_OFF + 80; // 120 (0x078)
const SC_RBX_OFF: usize = UC_MCONTEXT_OFF + 88; // 128 (0x080)
const SC_RDX_OFF: usize = UC_MCONTEXT_OFF + 96; // 136 (0x088)
const SC_RAX_OFF: usize = UC_MCONTEXT_OFF + 104; // 144 (0x090)
const SC_RCX_OFF: usize = UC_MCONTEXT_OFF + 112; // 152 (0x098)
const SC_RSP_OFF: usize = UC_MCONTEXT_OFF + 120; // 160 (0x0a0)
const SC_RIP_OFF: usize = UC_MCONTEXT_OFF + 128; // 168 (0x0a8)
const SC_EFL_OFF: usize = UC_MCONTEXT_OFF + 136; // 176 (0x0b0)
const SC_CS_OFF: usize = UC_MCONTEXT_OFF + 144; // 184 (0x0b8) u16
const SC_GS_OFF: usize = UC_MCONTEXT_OFF + 146; // 186 (0x0ba) u16
const SC_FS_OFF: usize = UC_MCONTEXT_OFF + 148; // 188 (0x0bc) u16
const SC_SS_OFF: usize = UC_MCONTEXT_OFF + 150; // 190 (0x0be) u16
const SC_FPSTATE_OFF: usize = UC_MCONTEXT_OFF + 184; // 224 (0x0e0)

const UC_FP_XSTATE: u64 = 1;
const UC_SIGCONTEXT_SS: u64 = 2;

const FP_SW_RESERVED_OFF: usize = 464; // 0x1d0
const FP_XSTATE_HDR_OFF: usize = 512; // 0x200
const FP_XSTATE_MAGIC1: u32 = 0x4650_5853; // "FPXS"
const FP_XSTATE_MAGIC2: u32 = 0x4650_5845; // "FPXE"

// ---------------------------------------------------------------------------
// Compile-time ABI assertions
// ---------------------------------------------------------------------------

comptime {
    if (@sizeOf(KernelSigAction) != 32) @compileError("KernelSigAction size != 32");
    if (@sizeOf(KernelSigAltStack) != 24) @compileError("KernelSigAltStack size != 24");
    if (@sizeOf(KernelITimerVal) != 32) @compileError("KernelITimerVal size != 32");
    if (@sizeOf(RestorerUnmap) != 16) @compileError("RestorerUnmap size != 16");
    if (@sizeOf(RestorerVma) != 48) @compileError("RestorerVma size != 48");
    if (@offsetOf(RestorerVma, "start") != 0) @compileError("RestorerVma.start offset != 0");
    if (@offsetOf(RestorerVma, "len") != 8) @compileError("RestorerVma.len offset != 8");
    if (@offsetOf(RestorerVma, "prot") != 16) @compileError("RestorerVma.prot offset != 16");
    if (@offsetOf(RestorerVma, "flags") != 20) @compileError("RestorerVma.flags offset != 20");
    if (@offsetOf(RestorerVma, "file_fd") != 24) @compileError("RestorerVma.file_fd offset != 24");
    if (@offsetOf(RestorerVma, "file_offset") != 32) @compileError("RestorerVma.file_offset offset != 32");
    if (@offsetOf(RestorerVma, "pages_img_offset") != 40) @compileError("RestorerVma.pages_img_offset offset != 40");
    if (@sizeOf(RestorerPageRun) != 24) @compileError("RestorerPageRun size != 24");
    if (@sizeOf(RestorerRegs) != 216) @compileError("RestorerRegs size != 216");

    // RestorerThread (280 bytes, align 8, zero implicit padding)
    if (@sizeOf(RestorerThread) != 280) @compileError("RestorerThread size != 280");
    if (@alignOf(RestorerThread) != 8) @compileError("RestorerThread align != 8");
    if (@offsetOf(RestorerThread, "regs") != 0) @compileError("RestorerThread.regs offset != 0");
    if (@offsetOf(RestorerThread, "sigmask") != 216) @compileError("RestorerThread.sigmask offset != 216");
    if (@offsetOf(RestorerThread, "fs_base") != 224) @compileError("RestorerThread.fs_base offset != 224");
    if (@offsetOf(RestorerThread, "gs_base") != 232) @compileError("RestorerThread.gs_base offset != 232");
    if (@offsetOf(RestorerThread, "xstate_ptr") != 240) @compileError("RestorerThread.xstate_ptr offset != 240");
    if (@offsetOf(RestorerThread, "xstate_len") != 248) @compileError("RestorerThread.xstate_len offset != 248");
    if (@offsetOf(RestorerThread, "_pad") != 252) @compileError("RestorerThread._pad offset != 252");
    if (@offsetOf(RestorerThread, "sigframe_scratch") != 256) @compileError("RestorerThread.sigframe_scratch offset != 256");
    if (@offsetOf(RestorerThread, "worker_stack_top") != 264) @compileError("RestorerThread.worker_stack_top offset != 264");
    if (@offsetOf(RestorerThread, "clear_child_tid") != 272) @compileError("RestorerThread.clear_child_tid offset != 272");

    // RestorerArgs (2584 bytes, align 8, zero implicit padding)
    if (@sizeOf(RestorerArgs) != 2584) @compileError("RestorerArgs size != 2584");
    if (@alignOf(RestorerArgs) != 8) @compileError("RestorerArgs align != 8");
    if (@offsetOf(RestorerArgs, "sigframe_scratch") != 2512) @compileError("RestorerArgs.sigframe_scratch offset != 2512");
    if (@offsetOf(RestorerArgs, "worker_count") != 2520) @compileError("RestorerArgs.worker_count offset != 2520");
    if (@offsetOf(RestorerArgs, "_mt_pad") != 2524) @compileError("RestorerArgs._mt_pad offset != 2524");
    if (@offsetOf(RestorerArgs, "workers_ptr") != 2528) @compileError("RestorerArgs.workers_ptr offset != 2528");
    if (@offsetOf(RestorerArgs, "barrier_ptr") != 2536) @compileError("RestorerArgs.barrier_ptr offset != 2536");
    if (@offsetOf(RestorerArgs, "sandbox_flags") != 2544) @compileError("RestorerArgs.sandbox_flags offset != 2544");
    if (@offsetOf(RestorerArgs, "landlock_fd") != 2548) @compileError("RestorerArgs.landlock_fd offset != 2548");
    if (@offsetOf(RestorerArgs, "seccomp_prog_ptr") != 2552) @compileError("RestorerArgs.seccomp_prog_ptr offset != 2552");
    if (@offsetOf(RestorerArgs, "seccomp_flags") != 2560) @compileError("RestorerArgs.seccomp_flags offset != 2560");
    if (@offsetOf(RestorerArgs, "_sb_pad") != 2564) @compileError("RestorerArgs._sb_pad offset != 2564");
    if (@offsetOf(RestorerArgs, "cap_bset_drop_mask") != 2568) @compileError("RestorerArgs.cap_bset_drop_mask offset != 2568");
    if (@offsetOf(RestorerArgs, "capset_data_ptr") != 2576) @compileError("RestorerArgs.capset_data_ptr offset != 2576");
    if (@sizeOf(KernelCapHeader) != 8) @compileError("KernelCapHeader size != 8");
    if (@sizeOf(KernelCapData) != 12) @compileError("KernelCapData size != 12");
}

// ---------------------------------------------------------------------------
// Linux x86_64 syscall constants & raw inline-asm wrappers
// ---------------------------------------------------------------------------

const SYS_close: u64 = 3;
const SYS_mmap: u64 = 9;
const SYS_mprotect: u64 = 10;
const SYS_munmap: u64 = 11;
const SYS_rt_sigaction: u64 = 13;
const SYS_rt_sigreturn: u64 = 15;
const SYS_pread64: u64 = 17;
const SYS_mremap: u64 = 25;
const SYS_setitimer: u64 = 38;
const SYS_clone: u64 = 56;
const SYS_sigaltstack: u64 = 131;
const SYS_arch_prctl: u64 = 158;
const SYS_futex: u64 = 202;
const SYS_set_tid_address: u64 = 218;
const SYS_capset: u64 = 126;
const SYS_prctl: u64 = 157;
const SYS_exit_group: u64 = 231;
const SYS_seccomp: u64 = 317;
const SYS_landlock_restrict_self: u64 = 446;

const PR_CAPBSET_DROP: u64 = 24;
const PR_SET_NO_NEW_PRIVS: u64 = 38;
const SECCOMP_SET_MODE_FILTER: u64 = 1;
const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;

const PROT_READ: u64 = 1;
const PROT_WRITE: u64 = 2;

const MAP_SHARED: u64 = 0x01;
const MAP_PRIVATE: u64 = 0x02;
const MAP_ANONYMOUS: u64 = 0x20;
const MAP_FIXED_NOREPLACE: u64 = 0x10_0000;

const MREMAP_MAYMOVE: u64 = 1;
const MREMAP_FIXED: u64 = 2;

const ARCH_SET_FS: u64 = 0x1002;

const FUTEX_WAIT_PRIVATE: u64 = 128;
const FUTEX_WAKE_PRIVATE: u64 = 129;

const CLONE_VM: u64 = 0x0000_0100;
const CLONE_FS: u64 = 0x0000_0200;
const CLONE_FILES: u64 = 0x0000_0400;
const CLONE_SIGHAND: u64 = 0x0000_0800;
const CLONE_THREAD: u64 = 0x0001_0000;
const CLONE_SYSVSEM: u64 = 0x0004_0000;

const WORKER_CLONE_FLAGS: u64 =
    CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD | CLONE_SYSVSEM;

inline fn syscall1(nr: u64, a1: u64) i64 {
    return asm volatile ("syscall"
        : [ret] "={rax}" (-> i64),
        : [nr] "{rax}" (nr),
          [a1] "{rdi}" (a1),
        : .{ .rcx = true, .r11 = true, .memory = true });
}

inline fn syscall2(nr: u64, a1: u64, a2: u64) i64 {
    return asm volatile ("syscall"
        : [ret] "={rax}" (-> i64),
        : [nr] "{rax}" (nr),
          [a1] "{rdi}" (a1),
          [a2] "{rsi}" (a2),
        : .{ .rcx = true, .r11 = true, .memory = true });
}

inline fn syscall3(nr: u64, a1: u64, a2: u64, a3: u64) i64 {
    return asm volatile ("syscall"
        : [ret] "={rax}" (-> i64),
        : [nr] "{rax}" (nr),
          [a1] "{rdi}" (a1),
          [a2] "{rsi}" (a2),
          [a3] "{rdx}" (a3),
        : .{ .rcx = true, .r11 = true, .memory = true });
}

inline fn syscall4(nr: u64, a1: u64, a2: u64, a3: u64, a4: u64) i64 {
    return asm volatile ("syscall"
        : [ret] "={rax}" (-> i64),
        : [nr] "{rax}" (nr),
          [a1] "{rdi}" (a1),
          [a2] "{rsi}" (a2),
          [a3] "{rdx}" (a3),
          [a4] "{r10}" (a4),
        : .{ .rcx = true, .r11 = true, .memory = true });
}

inline fn syscall5(nr: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) i64 {
    return asm volatile ("syscall"
        : [ret] "={rax}" (-> i64),
        : [nr] "{rax}" (nr),
          [a1] "{rdi}" (a1),
          [a2] "{rsi}" (a2),
          [a3] "{rdx}" (a3),
          [a4] "{r10}" (a4),
          [a5] "{r8}" (a5),
        : .{ .rcx = true, .r11 = true, .memory = true });
}

inline fn syscall6(nr: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64, a6: u64) i64 {
    return asm volatile ("syscall"
        : [ret] "={rax}" (-> i64),
        : [nr] "{rax}" (nr),
          [a1] "{rdi}" (a1),
          [a2] "{rsi}" (a2),
          [a3] "{rdx}" (a3),
          [a4] "{r10}" (a4),
          [a5] "{r8}" (a5),
          [a6] "{r9}" (a6),
        : .{ .rcx = true, .r11 = true, .memory = true });
}

fn die(code: u64) noreturn {
    _ = syscall1(SYS_exit_group, code);
    unreachable;
}

inline fn isSysErr(ret: i64) bool {
    // Linux returns -errno in [-4095, -1].
    return @as(u64, @bitCast(ret)) > @as(u64, @bitCast(@as(i64, -4096)));
}

inline fn zeroBytes(base: [*]volatile u8, len: usize) void {
    var i: usize = 0;
    while (i < len) : (i += 1) {
        base[i] = 0;
    }
}

inline fn copyBytes(dst: [*]volatile u8, src: [*]const u8, len: usize) void {
    var i: usize = 0;
    while (i < len) : (i += 1) {
        dst[i] = src[i];
    }
}

inline fn writeU64(base: [*]u8, off: usize, val: u64) void {
    const p: *align(1) u64 = @ptrCast(base + off);
    p.* = val;
}

inline fn writeU32(base: [*]u8, off: usize, val: u32) void {
    const p: *align(1) u32 = @ptrCast(base + off);
    p.* = val;
}

inline fn readU32(base: [*]const u8, off: usize) u32 {
    const p: *align(1) const u32 = @ptrCast(base + off);
    return p.*;
}

inline fn readU64(base: [*]const u8, off: usize) u64 {
    const p: *align(1) const u64 = @ptrCast(base + off);
    return p.*;
}

inline fn writeU16(base: [*]u8, off: usize, val: u16) void {
    const p: *align(1) u16 = @ptrCast(base + off);
    p.* = val;
}

// ---------------------------------------------------------------------------
// Shared sigframe builder + optional barrier + rt_sigreturn
// ---------------------------------------------------------------------------

fn barrierWait(counter: *volatile u32, expected: u32) void {
    const prev = @atomicRmw(u32, counter, .Add, 1, .acq_rel);
    if (prev + 1 >= expected) {
        _ = syscall3(SYS_futex, @intFromPtr(counter), FUTEX_WAKE_PRIVATE, expected);
        return;
    }
    while (@atomicLoad(u32, counter, .acquire) < expected) {
        const cur = @atomicLoad(u32, counter, .acquire);
        if (cur >= expected) break;
        _ = syscall4(SYS_futex, @intFromPtr(counter), FUTEX_WAIT_PRIVATE, cur, 0);
    }
}

/// Builds `ucontext_t` (+ optional 64-byte-aligned `xstate` + `FP_XSTATE_MAGIC2`)
/// inside `sigframe_scratch`, optionally synchronizes all threads on `barrier_ptr`,
/// then pivots `RSP` to `uc` and invokes `SYS_rt_sigreturn` (15).
///
/// Shared by both the main thread (`_start`) and every worker (`workerEntry`).
fn buildSigframeAndReturn(
    regs: *const RestorerRegs,
    sigmask: u64,
    xstate_ptr: u64,
    xstate_len: u32,
    sigframe_scratch: u64,
    barrier_ptr: u64,
    total_threads: u32,
) noreturn {
    // Place uc at scratch + 64 so `frame->pretcode` at (rsp - 8) stays inside
    // the scratch mapping and uc remains 64-byte aligned.
    const uc_addr: u64 = (sigframe_scratch + 64) & ~@as(u64, 63);
    const uc: [*]u8 = @ptrFromInt(uc_addr);
    zeroBytes(uc, UCONTEXT_SIZE);

    var uc_flags: u64 = 0;
    if (regs.ss != 0) {
        uc_flags |= UC_SIGCONTEXT_SS;
    }

    // Populate sigcontext registers.
    writeU64(uc, SC_R8_OFF, regs.r8);
    writeU64(uc, SC_R9_OFF, regs.r9);
    writeU64(uc, SC_R10_OFF, regs.r10);
    writeU64(uc, SC_R11_OFF, regs.r11);
    writeU64(uc, SC_R12_OFF, regs.r12);
    writeU64(uc, SC_R13_OFF, regs.r13);
    writeU64(uc, SC_R14_OFF, regs.r14);
    writeU64(uc, SC_R15_OFF, regs.r15);
    writeU64(uc, SC_RDI_OFF, regs.rdi);
    writeU64(uc, SC_RSI_OFF, regs.rsi);
    writeU64(uc, SC_RBP_OFF, regs.rbp);
    writeU64(uc, SC_RBX_OFF, regs.rbx);
    writeU64(uc, SC_RDX_OFF, regs.rdx);
    writeU64(uc, SC_RAX_OFF, regs.rax);
    writeU64(uc, SC_RCX_OFF, regs.rcx);
    writeU64(uc, SC_RSP_OFF, regs.rsp);
    writeU64(uc, SC_RIP_OFF, regs.rip);
    writeU64(uc, SC_EFL_OFF, regs.eflags);
    writeU16(uc, SC_CS_OFF, @truncate(regs.cs));
    writeU16(uc, SC_GS_OFF, @truncate(regs.gs));
    writeU16(uc, SC_FS_OFF, @truncate(regs.fs));
    writeU16(uc, SC_SS_OFF, @truncate(regs.ss));

    // Populate signal mask.
    writeU64(uc, UC_SIGMASK_OFF, sigmask);

    // Optional FPU / XSAVE state.
    if (xstate_ptr != 0 and xstate_len > 0) {
        const fp_addr: u64 = (uc_addr + UCONTEXT_SIZE + 63) & ~@as(u64, 63);
        const fp: [*]u8 = @ptrFromInt(fp_addr);
        const src: [*]const u8 = @ptrFromInt(xstate_ptr);
        const xlen: usize = xstate_len;
        copyBytes(fp, src, xlen);

        // If the buffer is a raw NT_X86_XSTATE dump (no sw_reserved magic1 yet),
        // populate _fpx_sw_bytes at offset 464 and FP_XSTATE_MAGIC2 trailer so
        // the kernel restores full extended state rather than legacy fxsave.
        if (xlen >= FP_XSTATE_HDR_OFF) {
            if (readU32(fp, FP_SW_RESERVED_OFF) != FP_XSTATE_MAGIC1) {
                const xfeatures: u64 = if (xlen >= FP_XSTATE_HDR_OFF + 8)
                    readU64(fp, FP_XSTATE_HDR_OFF)
                else
                    0;
                writeU32(fp, FP_SW_RESERVED_OFF + 0, FP_XSTATE_MAGIC1);
                writeU32(fp, FP_SW_RESERVED_OFF + 4, @as(u32, @intCast(xlen + 4)));
                writeU64(fp, FP_SW_RESERVED_OFF + 8, xfeatures);
                writeU32(fp, FP_SW_RESERVED_OFF + 16, @as(u32, @intCast(xlen)));
                writeU32(fp, xlen, FP_XSTATE_MAGIC2);
            } else {
                // NT_X86_XSTATE already sets sw_reserved.magic1 and xstate_size,
                // but does NOT include the 4-byte FP_XSTATE_MAGIC2 trailer at fp[xstate_size].
                const xs_size: usize = readU32(fp, FP_SW_RESERVED_OFF + 16);
                const trail_off: usize = if (xs_size >= FP_XSTATE_HDR_OFF and xs_size <= xlen) xs_size else xlen;
                writeU32(fp, FP_SW_RESERVED_OFF + 4, @as(u32, @intCast(trail_off + 4)));
                writeU32(fp, trail_off, FP_XSTATE_MAGIC2);
            }
            uc_flags |= UC_FP_XSTATE;
        }
        writeU64(uc, SC_FPSTATE_OFF, fp_addr);
    }

    writeU64(uc, UC_FLAGS_OFF, uc_flags);

    // Synchronize all threads before everyone enters rt_sigreturn together.
    if (barrier_ptr != 0 and total_threads > 1) {
        const barrier: *volatile u32 = @ptrFromInt(barrier_ptr);
        barrierWait(barrier, total_threads);
    }

    // Pivot RSP to ucontext_t and invoke SYS_rt_sigreturn (15).
    asm volatile (
        \\mov %[uc], %%rsp
        \\mov %[nr], %%eax
        \\syscall
        \\ud2
        :
        : [uc] "r" (uc_addr),
          [nr] "i" (SYS_rt_sigreturn),
        : .{ .memory = true });
    unreachable;
}

// ---------------------------------------------------------------------------
// Phase 2 Multi-Thread Worker Entry & Race-Free x86_64 SYS_clone
// ---------------------------------------------------------------------------

fn workerEntry(
    w: *const RestorerThread,
    barrier_ptr: u64,
    total_threads: u32,
) callconv(.c) noreturn {
    if (isSysErr(syscall2(SYS_arch_prctl, ARCH_SET_FS, w.fs_base))) {
        die(108);
    }

    if (w.clear_child_tid != 0) {
        _ = syscall1(SYS_set_tid_address, w.clear_child_tid);
    }

    buildSigframeAndReturn(
        &w.regs,
        w.sigmask,
        w.xstate_ptr,
        w.xstate_len,
        w.sigframe_scratch,
        barrier_ptr,
        total_threads,
    );
}

/// Spawns one worker thread via raw `SYS_clone` without EVER reading the
/// parent's stack in the child after `syscall`.
///
/// On x86_64 Linux, `syscall` only clobbers `rax`, `rcx`, and `r11`. We pass
/// the child's entry function and arguments in `r12`, `r13`, `r14`, `r15`
/// (unused by `SYS_clone`, preserved across `syscall` in both parent and
/// child), and set `rdx = r10 = r8 = 0`. In the child (`rax == 0`), we
/// immediately set `rsp` to the 16-byte-aligned `child_stack`, adjust for the
/// SysV ABI entry alignment (`rsp % 16 == 8`), load `(rdi, rsi, edx)`, and
/// tail-jump to `workerEntry` (noreturn).
inline fn spawnWorker(
    worker_ptr: u64,
    child_stack: u64,
    barrier_ptr: u64,
    total_threads: u32,
) i64 {
    const entry_addr: u64 = @intFromPtr(&workerEntry);
    return asm volatile (
        \\syscall
        \\test %%rax, %%rax
        \\jnz 1f
        \\mov %%rsi, %%rsp
        \\and $-16, %%rsp
        \\sub $8, %%rsp
        \\mov %%r12, %%rdi
        \\mov %%r13, %%rsi
        \\mov %%r14d, %%edx
        \\jmp *%%r15
        \\1:
        : [ret] "={rax}" (-> i64),
        : [nr] "{rax}" (SYS_clone),
          [flags] "{rdi}" (WORKER_CLONE_FLAGS),
          [stack] "{rsi}" (child_stack),
          [ptid] "{rdx}" (@as(u64, 0)),
          [ctid] "{r10}" (@as(u64, 0)),
          [tls] "{r8}" (@as(u64, 0)),
          [worker] "{r12}" (worker_ptr),
          [barrier] "{r13}" (barrier_ptr),
          [total] "{r14}" (@as(u64, total_threads)),
          [entry] "{r15}" (entry_addr),
        : .{ .rcx = true, .r11 = true, .cc = true, .memory = true });
}

// ---------------------------------------------------------------------------
// Entry point at byte offset 0 (.text.entry)
// ---------------------------------------------------------------------------

export fn _start(args: *const RestorerArgs) linksection(".text.entry") callconv(.c) noreturn {
    if (args.magic != RESTORER_MAGIC) {
        die(100);
    }

    // 1. munmap every entry in unmaps[0..unmap_count].
    if (args.unmap_count > 0) {
        const unmaps: [*]const RestorerUnmap = @ptrFromInt(args.unmaps_ptr);
        var i: u32 = 0;
        while (i < args.unmap_count) : (i += 1) {
            const u = unmaps[i];
            if (u.len == 0) continue;
            if (isSysErr(syscall2(SYS_munmap, u.start, u.len))) {
                die(101);
            }
        }
    }

    // 2. Relocate vDSO if needed.
    if (args.cur_vdso_addr != 0 and args.saved_vdso_addr != 0 and args.cur_vdso_addr != args.saved_vdso_addr) {
        const r = syscall5(
            SYS_mremap,
            args.cur_vdso_addr,
            args.cur_vdso_len,
            args.cur_vdso_len,
            MREMAP_MAYMOVE | MREMAP_FIXED,
            args.saved_vdso_addr,
        );
        if (isSysErr(r)) {
            die(102);
        }
    }

    // 3. Map every VMA (skipping vdso/vvar) as RW with MAP_FIXED_NOREPLACE.
    if (args.vma_count > 0) {
        const vmas: [*]const RestorerVma = @ptrFromInt(args.vmas_ptr);
        var i: u32 = 0;
        while (i < args.vma_count) : (i += 1) {
            const v = vmas[i];
            if ((v.flags & (VMA_FLAG_VDSO | VMA_FLAG_VVAR)) != 0) continue;
            if (v.len == 0) continue;

            var mmap_flags: u64 = MAP_FIXED_NOREPLACE;
            if ((v.flags & VMA_FLAG_SHARED) != 0) {
                mmap_flags |= MAP_SHARED;
            } else {
                mmap_flags |= MAP_PRIVATE;
            }

            var fd: u64 = @bitCast(@as(i64, -1));
            var offset: u64 = 0;
            if ((v.flags & VMA_FLAG_ANON) != 0 or (v.flags & VMA_FLAG_FILE) == 0) {
                mmap_flags |= MAP_ANONYMOUS;
            } else {
                fd = @bitCast(@as(i64, v.file_fd));
                offset = v.file_offset;
            }

            const r = syscall6(
                SYS_mmap,
                v.start,
                v.len,
                PROT_READ | PROT_WRITE,
                mmap_flags,
                fd,
                offset,
            );
            if (isSysErr(r) or @as(u64, @bitCast(r)) != v.start) {
                die(103);
            }
        }
    }

    // 4. Restore page runs from pages_fd via pread64 loop handling short reads.
    if (args.page_run_count > 0) {
        const runs: [*]const RestorerPageRun = @ptrFromInt(args.page_runs_ptr);
        const pfd: u64 = @bitCast(@as(i64, args.pages_fd));
        var i: u32 = 0;
        while (i < args.page_run_count) : (i += 1) {
            const run = runs[i];
            var done: u64 = 0;
            while (done < run.len) {
                const n = syscall4(
                    SYS_pread64,
                    pfd,
                    run.dest_addr + done,
                    run.len - done,
                    run.img_offset + done,
                );
                if (n <= 0) {
                    die(104);
                }
                done += @as(u64, @bitCast(n));
            }
        }
    }

    // 5. Restore final VMA protections via mprotect (skipping vdso/vvar).
    if (args.vma_count > 0) {
        const vmas: [*]const RestorerVma = @ptrFromInt(args.vmas_ptr);
        var i: u32 = 0;
        while (i < args.vma_count) : (i += 1) {
            const v = vmas[i];
            if ((v.flags & (VMA_FLAG_VDSO | VMA_FLAG_VVAR)) != 0) continue;
            if (v.len == 0) continue;
            if (isSysErr(syscall3(SYS_mprotect, v.start, v.len, v.prot))) {
                die(105);
            }
        }
    }

    // 6. Restore sigactions (1..64, skipping 9=SIGKILL and 19=SIGSTOP),
    //    altstack (if ss_size != 0), itimers (0..3), and fs_base.
    var sig: u64 = 1;
    while (sig <= 64) : (sig += 1) {
        if (sig == 9 or sig == 19) continue;
        const sa_ptr = @intFromPtr(&args.sigactions[sig - 1]);
        if (isSysErr(syscall4(SYS_rt_sigaction, sig, sa_ptr, 0, 8))) {
            die(106);
        }
    }

    if (args.altstack.ss_size != 0) {
        if (isSysErr(syscall2(SYS_sigaltstack, @intFromPtr(&args.altstack), 0))) {
            die(106);
        }
    }

    var which: u64 = 0;
    while (which < 3) : (which += 1) {
        const it_ptr = @intFromPtr(&args.itimers[which]);
        if (isSysErr(syscall3(SYS_setitimer, which, it_ptr, 0))) {
            die(106);
        }
    }

    if (isSysErr(syscall2(SYS_arch_prctl, ARCH_SET_FS, args.regs.fs_base))) {
        die(106);
    }

    // 7. Close pages_fd and every FD in close_fds[0..close_fds_count].
    if (args.pages_fd >= 0) {
        _ = syscall1(SYS_close, @bitCast(@as(i64, args.pages_fd)));
    }
    if (args.close_fds_count > 0) {
        const fds: [*]const i32 = @ptrFromInt(args.close_fds_ptr);
        var i: u32 = 0;
        while (i < args.close_fds_count) : (i += 1) {
            const fd = fds[i];
            if (fd >= 0) {
                _ = syscall1(SYS_close, @bitCast(@as(i64, fd)));
            }
        }
    }

    // 7b. Optional sandbox re-confinement before spawning worker threads so all
    //     threads inherit no_new_privs, capability drops, Landlock domain, and seccomp.
    if ((args.sandbox_flags & SANDBOX_FLAG_NO_NEW_PRIVS) != 0) {
        if (isSysErr(syscall5(SYS_prctl, PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0))) {
            die(109);
        }
    }
    if (args.cap_bset_drop_mask != 0) {
        var cap: u6 = 0;
        while (true) {
            if ((args.cap_bset_drop_mask & (@as(u64, 1) << cap)) != 0) {
                if (isSysErr(syscall5(SYS_prctl, PR_CAPBSET_DROP, cap, 0, 0, 0))) {
                    die(110);
                }
            }
            if (cap == 63) break;
            cap += 1;
        }
    }
    if (args.landlock_fd >= 0) {
        const ll_fd: u64 = @bitCast(@as(i64, args.landlock_fd));
        if (isSysErr(syscall2(SYS_landlock_restrict_self, ll_fd, 0))) {
            die(111);
        }
        _ = syscall1(SYS_close, ll_fd);
    }
    if (args.seccomp_prog_ptr != 0) {
        if (isSysErr(syscall3(SYS_seccomp, SECCOMP_SET_MODE_FILTER, args.seccomp_flags, args.seccomp_prog_ptr))) {
            die(112);
        }
    }
    if (args.capset_data_ptr != 0) {
        var hdr = KernelCapHeader{ .version = LINUX_CAPABILITY_VERSION_3, .pid = 0 };
        if (isSysErr(syscall2(SYS_capset, @intFromPtr(&hdr), args.capset_data_ptr))) {
            die(113);
        }
    } else if ((args.sandbox_flags & SANDBOX_FLAG_CAPSET_ZERO) != 0) {
        var hdr = KernelCapHeader{ .version = LINUX_CAPABILITY_VERSION_3, .pid = 0 };
        var zero_caps = [_]KernelCapData{
            .{ .effective = 0, .permitted = 0, .inheritable = 0 },
            .{ .effective = 0, .permitted = 0, .inheritable = 0 },
        };
        if (isSysErr(syscall2(SYS_capset, @intFromPtr(&hdr), @intFromPtr(&zero_caps)))) {
            die(113);
        }
    }

    // 8. Phase 2: spawn worker threads now that memory, protections, signals,
    //    timers, and FDs are finalized. Workers immediately switch to their own
    //    stack, restore TLS/clear_child_tid, build their sigframe, and wait at
    //    the shared futex barrier before everyone enters rt_sigreturn together.
    const total_threads: u32 = args.worker_count + 1;
    if (args.worker_count > 0) {
        const workers: [*]const RestorerThread = @ptrFromInt(args.workers_ptr);
        var i: u32 = 0;
        while (i < args.worker_count) : (i += 1) {
            const w = &workers[i];
            const child_tid = spawnWorker(
                @intFromPtr(w),
                w.worker_stack_top,
                args.barrier_ptr,
                total_threads,
            );
            if (isSysErr(child_tid)) {
                die(107);
            }
        }
    }

    // 9. Main thread builds its sigframe, waits at the barrier (if multi-threaded),
    //    and invokes rt_sigreturn.
    buildSigframeAndReturn(
        &args.regs,
        args.sigmask,
        args.xstate_ptr,
        args.xstate_len,
        args.sigframe_scratch,
        args.barrier_ptr,
        total_threads,
    );
}
