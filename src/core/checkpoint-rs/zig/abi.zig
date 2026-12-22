pub const PARASITE_MAGIC: u64 = 0x5046_5041_5241_5331; // "PFPARAS1"
pub const SIG_COUNT: u32 = 64;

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

pub const ParasiteOutput = extern struct {
    magic: u64,
    status: i32,
    sig_count: u32,
    sigactions: [SIG_COUNT]KernelSigAction,
    altstack: KernelSigAltStack,
    itimers: [3]KernelITimerVal,
    fs_base: u64,
    gs_base: u64,
    brk_addr: u64,
};

comptime {
    if (@sizeOf(KernelSigAction) != 32) @compileError("KernelSigAction size != 32");
    if (@offsetOf(KernelSigAction, "sa_handler") != 0) @compileError("KernelSigAction.sa_handler offset");
    if (@offsetOf(KernelSigAction, "sa_flags") != 8) @compileError("KernelSigAction.sa_flags offset");
    if (@offsetOf(KernelSigAction, "sa_restorer") != 16) @compileError("KernelSigAction.sa_restorer offset");
    if (@offsetOf(KernelSigAction, "sa_mask") != 24) @compileError("KernelSigAction.sa_mask offset");

    if (@sizeOf(KernelSigAltStack) != 24) @compileError("KernelSigAltStack size != 24");
    if (@offsetOf(KernelSigAltStack, "ss_sp") != 0) @compileError("KernelSigAltStack.ss_sp offset");
    if (@offsetOf(KernelSigAltStack, "ss_flags") != 8) @compileError("KernelSigAltStack.ss_flags offset");
    if (@offsetOf(KernelSigAltStack, "_pad") != 12) @compileError("KernelSigAltStack._pad offset");
    if (@offsetOf(KernelSigAltStack, "ss_size") != 16) @compileError("KernelSigAltStack.ss_size offset");

    if (@sizeOf(KernelITimerVal) != 32) @compileError("KernelITimerVal size != 32");
    if (@offsetOf(KernelITimerVal, "it_interval_sec") != 0) @compileError("KernelITimerVal.it_interval_sec offset");
    if (@offsetOf(KernelITimerVal, "it_interval_usec") != 8) @compileError("KernelITimerVal.it_interval_usec offset");
    if (@offsetOf(KernelITimerVal, "it_value_sec") != 16) @compileError("KernelITimerVal.it_value_sec offset");
    if (@offsetOf(KernelITimerVal, "it_value_usec") != 24) @compileError("KernelITimerVal.it_value_usec offset");

    if (@sizeOf(ParasiteOutput) != 2208) @compileError("ParasiteOutput size != 2208");
    if (@offsetOf(ParasiteOutput, "magic") != 0) @compileError("ParasiteOutput.magic offset");
    if (@offsetOf(ParasiteOutput, "status") != 8) @compileError("ParasiteOutput.status offset");
    if (@offsetOf(ParasiteOutput, "sig_count") != 12) @compileError("ParasiteOutput.sig_count offset");
    if (@offsetOf(ParasiteOutput, "sigactions") != 16) @compileError("ParasiteOutput.sigactions offset");
    if (@offsetOf(ParasiteOutput, "altstack") != 2064) @compileError("ParasiteOutput.altstack offset");
    if (@offsetOf(ParasiteOutput, "itimers") != 2088) @compileError("ParasiteOutput.itimers offset");
    if (@offsetOf(ParasiteOutput, "fs_base") != 2184) @compileError("ParasiteOutput.fs_base offset");
    if (@offsetOf(ParasiteOutput, "gs_base") != 2192) @compileError("ParasiteOutput.gs_base offset");
    if (@offsetOf(ParasiteOutput, "brk_addr") != 2200) @compileError("ParasiteOutput.brk_addr offset");
}
