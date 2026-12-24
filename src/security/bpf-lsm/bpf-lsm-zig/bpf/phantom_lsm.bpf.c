// SPDX-License-Identifier: GPL-2.0-or-later
// Phantom Fragment - Minimalist eBPF LSM Security Monitor
//
// Freestanding BPF C program (no libbpf / vmlinux.h dependency).
// Compile with:
//   zig cc -target bpfel-freestanding -O2 -g -c bpf/phantom_lsm.bpf.c -o phantom_lsm.bpf.o
//
// Hooks mirror Phantom's BPF-LSM policy model:
// - file_open:           restrict file opens for PIDs in policy_map (mode 1)
// - bprm_check_security: restrict execve/binary execution for PIDs in policy_map (mode 1)
// - sb_mount:            restrict mount operations for PIDs in policy_map (mode 1)
// - sys_enter_execve:    lightweight telemetry tracepoint

#define __TARGET_ARCH_x86

typedef unsigned long long __u64;
typedef unsigned int __u32;
typedef int __s32;

#define SEC(name) __attribute__((section(name), used))
#define EPERM 1

// BPF map type
#define BPF_MAP_TYPE_HASH 1

// BPF helper IDs
#define BPF_FUNC_map_lookup_elem 1
#define BPF_FUNC_trace_printk 6
#define BPF_FUNC_get_current_pid_tgid 14

static void *(*bpf_map_lookup_elem)(void *map, const void *key) =
    (void *)BPF_FUNC_map_lookup_elem;
static long (*bpf_trace_printk)(const char *fmt, __u32 fmt_size, ...) =
    (void *)BPF_FUNC_trace_printk;
static __u64 (*bpf_get_current_pid_tgid)(void) =
    (void *)BPF_FUNC_get_current_pid_tgid;

// Legacy map definition (self-contained, no BTF map macro dependency)
struct bpf_map_def {
    __u32 type;
    __u32 key_size;
    __u32 value_size;
    __u32 max_entries;
    __u32 map_flags;
};

// Map: PID (u32) -> Policy Mode (u32)
//   0 = POLICY_ALLOW
//   1 = POLICY_STRICT (deny restricted LSM operations with -EPERM)
SEC(".maps")
struct bpf_map_def policy_map = {
    .type = BPF_MAP_TYPE_HASH,
    .key_size = sizeof(__u32),
    .value_size = sizeof(__u32),
    .max_entries = 1024,
    .map_flags = 0,
};

static __inline int enforce_pid_policy(const char *hook, __u32 hook_len) {
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 pid = (__u32)(pid_tgid >> 32);

    __u32 *policy = bpf_map_lookup_elem(&policy_map, &pid);
    if (!policy) {
        return 0;
    }

    if (*policy == 1) {
        char fmt[] = "phantom_lsm: denied pid=%u hook=%s\n";
        (void)hook_len;
        bpf_trace_printk(fmt, sizeof(fmt), pid, hook);
        return -EPERM;
    }

    return 0;
}

SEC("lsm/file_open")
int phantom_file_open(void *ctx) {
    (void)ctx;
    static const char hook[] = "file_open";
    return enforce_pid_policy(hook, sizeof(hook));
}

SEC("lsm/bprm_check_security")
int phantom_bprm_check_security(void *ctx) {
    (void)ctx;
    static const char hook[] = "bprm_check_security";
    return enforce_pid_policy(hook, sizeof(hook));
}

SEC("lsm/sb_mount")
int phantom_sb_mount(void *ctx) {
    (void)ctx;
    static const char hook[] = "sb_mount";
    return enforce_pid_policy(hook, sizeof(hook));
}

struct trace_event_raw_sys_enter {
    __u64 unused;
    __u64 id;
    __u64 args[6];
};

SEC("tracepoint/syscalls/sys_enter_execve")
int trace_execve(struct trace_event_raw_sys_enter *ctx) {
    (void)ctx;
    char msg[] = "phantom_lsm: execve\n";
    bpf_trace_printk(msg, sizeof(msg));
    return 0;
}

char _license[] SEC("license") = "GPL";
