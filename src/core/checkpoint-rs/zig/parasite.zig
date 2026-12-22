const abi = @import("abi.zig");

const SYS_brk: usize = 12;
const SYS_rt_sigaction: usize = 13;
const SYS_getitimer: usize = 36;
const SYS_sigaltstack: usize = 131;
const SYS_arch_prctl: usize = 158;

const SIGKILL: usize = 9;
const SIGSTOP: usize = 19;

const ARCH_GET_FS: usize = 0x1003;
const ARCH_GET_GS: usize = 0x1004;

inline fn syscall1(num: usize, arg1: usize) isize {
    return asm volatile ("syscall"
        : [ret] "={rax}" (-> isize),
        : [num] "{rax}" (num),
          [arg1] "{rdi}" (arg1),
        : .{ .rcx = true, .r11 = true, .memory = true });
}

inline fn syscall2(num: usize, arg1: usize, arg2: usize) isize {
    return asm volatile ("syscall"
        : [ret] "={rax}" (-> isize),
        : [num] "{rax}" (num),
          [arg1] "{rdi}" (arg1),
          [arg2] "{rsi}" (arg2),
        : .{ .rcx = true, .r11 = true, .memory = true });
}

inline fn syscall4(num: usize, arg1: usize, arg2: usize, arg3: usize, arg4: usize) isize {
    return asm volatile ("syscall"
        : [ret] "={rax}" (-> isize),
        : [num] "{rax}" (num),
          [arg1] "{rdi}" (arg1),
          [arg2] "{rsi}" (arg2),
          [arg3] "{rdx}" (arg3),
          [arg4] "{r10}" (arg4),
        : .{ .rcx = true, .r11 = true, .memory = true });
}

inline fn isSyscallErr(rc: isize) bool {
    return rc < 0 and rc >= -4095;
}

inline fn trapLoop() noreturn {
    while (true) {
        asm volatile ("int3" ::: .{ .memory = true });
    }
}

export fn _start(out: *abi.ParasiteOutput) linksection(".text.entry") callconv(.c) noreturn {
    out.magic = abi.PARASITE_MAGIC;
    out.sig_count = abi.SIG_COUNT;
    out.status = 0;

    // 1. Capture signal dispositions for signals 1..64 via rt_sigaction(sig, NULL, &slot, 8).
    var sig: usize = 1;
    while (sig <= abi.SIG_COUNT) : (sig += 1) {
        const slot = &out.sigactions[sig - 1];
        if (sig == SIGKILL or sig == SIGSTOP) {
            slot.sa_handler = 0;
            slot.sa_flags = 0;
            slot.sa_restorer = 0;
            slot.sa_mask = 0;
            continue;
        }
        const rc = syscall4(SYS_rt_sigaction, sig, 0, @intFromPtr(slot), 8);
        if (isSyscallErr(rc)) {
            out.status = @intCast(rc);
            trapLoop();
        }
    }

    // 2. Capture alternate signal stack via sigaltstack(NULL, &out.altstack).
    {
        const rc = syscall2(SYS_sigaltstack, 0, @intFromPtr(&out.altstack));
        if (isSyscallErr(rc)) {
            out.status = @intCast(rc);
            trapLoop();
        }
    }

    // 3. Capture interval timers REAL (0), VIRTUAL (1), PROF (2) via getitimer.
    var which: usize = 0;
    while (which < 3) : (which += 1) {
        const rc = syscall2(SYS_getitimer, which, @intFromPtr(&out.itimers[which]));
        if (isSyscallErr(rc)) {
            out.status = @intCast(rc);
            trapLoop();
        }
    }

    // 4. Capture TLS segment bases via arch_prctl.
    {
        const rc = syscall2(SYS_arch_prctl, ARCH_GET_FS, @intFromPtr(&out.fs_base));
        if (isSyscallErr(rc)) {
            out.status = @intCast(rc);
            trapLoop();
        }
    }
    {
        const rc = syscall2(SYS_arch_prctl, ARCH_GET_GS, @intFromPtr(&out.gs_base));
        if (isSyscallErr(rc)) {
            out.status = @intCast(rc);
            trapLoop();
        }
    }

    // 5. Capture current program break via brk(0).
    out.brk_addr = @bitCast(syscall1(SYS_brk, 0));

    trapLoop();
}
