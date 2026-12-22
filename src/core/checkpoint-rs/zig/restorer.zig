// Freestanding x86_64 PIC restorer blob for Phantom Fragment (src/core/checkpoint-rs).
// Build: zig build-obj -target x86_64-freestanding -O ReleaseSmall -fPIC -fno-stack-check -fno-stack-protector restorer.zig
//        ld.lld -T restorer.ld --oformat=elf64-x86-64 -o restorer.elf restorer.o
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
const SYS_sigaltstack: u64 = 131;
const SYS_arch_prctl: u64 = 158;
const SYS_exit_group: u64 = 231;

const PROT_READ: u64 = 1;
const PROT_WRITE: u64 = 2;

const MAP_SHARED: u64 = 0x01;
const MAP_PRIVATE: u64 = 0x02;
const MAP_ANONYMOUS: u64 = 0x20;
const MAP_FIXED_NOREPLACE: u64 = 0x10_0000;

const MREMAP_MAYMOVE: u64 = 1;
const MREMAP_FIXED: u64 = 2;

const ARCH_SET_FS: u64 = 0x1002;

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

    // 8. Build ucontext_t (+ optional 64-byte-aligned xstate/fpstate) inside
    //    args.sigframe_scratch, then pivot RSP to uc and invoke rt_sigreturn (15).
    //    Place uc at scratch + 64 so `frame->pretcode` at (rsp - 8) stays inside
    //    the scratch mapping and uc remains 64-byte aligned.
    const uc_addr: u64 = (args.sigframe_scratch + 64) & ~@as(u64, 63);
    const uc: [*]u8 = @ptrFromInt(uc_addr);
    zeroBytes(uc, UCONTEXT_SIZE);

    var uc_flags: u64 = 0;
    if (args.regs.ss != 0) {
        uc_flags |= UC_SIGCONTEXT_SS;
    }

    // Populate sigcontext registers.
    const r = &args.regs;
    writeU64(uc, SC_R8_OFF, r.r8);
    writeU64(uc, SC_R9_OFF, r.r9);
    writeU64(uc, SC_R10_OFF, r.r10);
    writeU64(uc, SC_R11_OFF, r.r11);
    writeU64(uc, SC_R12_OFF, r.r12);
    writeU64(uc, SC_R13_OFF, r.r13);
    writeU64(uc, SC_R14_OFF, r.r14);
    writeU64(uc, SC_R15_OFF, r.r15);
    writeU64(uc, SC_RDI_OFF, r.rdi);
    writeU64(uc, SC_RSI_OFF, r.rsi);
    writeU64(uc, SC_RBP_OFF, r.rbp);
    writeU64(uc, SC_RBX_OFF, r.rbx);
    writeU64(uc, SC_RDX_OFF, r.rdx);
    writeU64(uc, SC_RAX_OFF, r.rax);
    writeU64(uc, SC_RCX_OFF, r.rcx);
    writeU64(uc, SC_RSP_OFF, r.rsp);
    writeU64(uc, SC_RIP_OFF, r.rip);
    writeU64(uc, SC_EFL_OFF, r.eflags);
    writeU16(uc, SC_CS_OFF, @truncate(r.cs));
    writeU16(uc, SC_GS_OFF, @truncate(r.gs));
    writeU16(uc, SC_FS_OFF, @truncate(r.fs));
    writeU16(uc, SC_SS_OFF, @truncate(r.ss));

    // Populate signal mask.
    writeU64(uc, UC_SIGMASK_OFF, args.sigmask);

    // Optional FPU / XSAVE state.
    if (args.xstate_ptr != 0 and args.xstate_len > 0) {
        const fp_addr: u64 = (uc_addr + UCONTEXT_SIZE + 63) & ~@as(u64, 63);
        const fp: [*]u8 = @ptrFromInt(fp_addr);
        const src: [*]const u8 = @ptrFromInt(args.xstate_ptr);
        const xlen: usize = args.xstate_len;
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
// Phase 2 Multi-Thread Primitives (clone + shared futex barrier)
// ---------------------------------------------------------------------------

pub const SYS_clone: usize = 56;
pub const SYS_futex: usize = 202;

pub const FUTEX_WAIT_PRIVATE: usize = 128;
pub const FUTEX_WAKE_PRIVATE: usize = 129;

pub const CLONE_VM: usize = 0x0000_0100;
pub const CLONE_FS: usize = 0x0000_0200;
pub const CLONE_FILES: usize = 0x0000_0400;
pub const CLONE_SIGHAND: usize = 0x0000_0800;
pub const CLONE_THREAD: usize = 0x0001_0000;
pub const CLONE_SYSVSEM: usize = 0x0004_0000;

/// Spins/sleeps on a private futex word until all `expected` threads arrive
/// at the pre-`rt_sigreturn` barrier, then wakes every waiter together.
pub fn barrierWait(counter: *volatile u32, expected: u32) void {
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

/// Raw x86_64 `clone(flags, child_stack, 0, 0, 0)` helper for worker fan-out.
pub fn cloneThread(flags: u64, child_stack: u64) i64 {
    return syscall2(SYS_clone, flags, child_stack);
}
