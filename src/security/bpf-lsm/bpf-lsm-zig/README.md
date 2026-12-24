# bpf-lsm-zig (Phantom Fragment)

Minimalist, **100% self-contained** Zig + C eBPF-LSM helper for Phantom Fragment.
No `libbpf`, `libelf`, or `vmlinux.h` dependency is required.

## Contents

- `bpf/phantom_lsm.bpf.c` — Freestanding eBPF-LSM C program defining `policy_map` (`BPF_MAP_TYPE_HASH`, `pid: u32 -> mode: u32`, `0=allow`, `1=strict/deny`) and hooks:
  - `lsm/file_open` (`phantom_file_open`)
  - `lsm/bprm_check_security` (`phantom_bprm_check_security`)
  - `lsm/sb_mount` (`phantom_sb_mount`)
  - `tracepoint/syscalls/sys_enter_execve` (`trace_execve`)
- `src/btf.zig` — Pure-Zig `/sys/kernel/btf/vmlinux` parser resolving `BTF_KIND_FUNC` type IDs for `bpf_lsm_<hook>`.
- `src/bpf.zig` — Direct Linux `bpf(2)` syscall wrappers (`BPF_MAP_CREATE`, `BPF_MAP_*_ELEM`, `BPF_PROG_LOAD`, `BPF_RAW_TRACEPOINT_OPEN`, `BPF_LINK_CREATE` with `BPF_LSM_MAC`, `BPF_OBJ_PIN`, `BPF_OBJ_GET`).
- `src/main.zig` — `phantom-bpf-helper` CLI binary.
- `build.zig` — Zig `0.17.1` build script compiling both `phantom-bpf-helper` and `zig-out/lib/phantom_lsm.bpf.o`.

## Build & Test

Requires Zig `0.17.1`:

```bash
zig build -Doptimize=ReleaseSmall
zig build test
```

Artifacts:
- `zig-out/bin/phantom-bpf-helper` — standalone userspace helper
- `zig-out/lib/phantom_lsm.bpf.o` — compiled eBPF-LSM object

## Privilege Separation

Grant minimal capabilities to the helper binary so Phantom itself does not need to run as `root`:

```bash
sudo setcap cap_bpf,cap_sys_admin+ep ./zig-out/bin/phantom-bpf-helper
```

On kernels 5.8+, `CAP_BPF` covers BPF map/program operations while `CAP_SYS_ADMIN` is still required by Linux to attach `BPF_PROG_TYPE_LSM` programs via BPF trampoline.

## Usage

```bash
# Check kernel BPF-LSM readiness (human-readable or JSON)
./zig-out/bin/phantom-bpf-helper status
./zig-out/bin/phantom-bpf-helper check --json

# Resolve an LSM hook's BTF func ID from /sys/kernel/btf/vmlinux
./zig-out/bin/phantom-bpf-helper resolve file_open
./zig-out/bin/phantom-bpf-helper resolve bprm_check_security
./zig-out/bin/phantom-bpf-helper resolve sb_mount

# Update or delete a PID entry in a pinned policy_map
./zig-out/bin/phantom-bpf-helper policy-set /sys/fs/bpf/phantom_policy_map <pid> 1
./zig-out/bin/phantom-bpf-helper policy-del /sys/fs/bpf/phantom_policy_map <pid>
```
