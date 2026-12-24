# Memory Discipline

Status: implemented (minimal Zig surface + safe Rust `BufferPool`). Last verified
against `24ad3795` (2026-12-24).

`memory-rs` (`src/memory/discipline/memory-rs/src/lib.rs`, 325 lines) combines a pure
safe-Rust reusable byte buffer pool with thin FFI wrappers around `memory-zig`
(`src/memory/discipline/memory-zig/src/main.zig`, 82 lines) for NUMA and KSM syscalls.

## What it provides

| Concern | Where | Status |
|---|---|---|
| Buffer pool | `memory-rs/src/lib.rs` (`BufferPool`, `BufferGuard`) | working; safe Rust `Mutex<Vec<Vec<u8>>>` (no Zig allocation) |
| CPU affinity | `memory-rs/src/lib.rs` (`set_cpu_affinity`) | working; `nix::sched::sched_setaffinity` |
| KSM enable | `memory-rs/src/lib.rs` (`enable_ksm`) | working; writes `"1"` to `/sys/kernel/mm/ksm/run` (needs root) |
| KSM advise | `memory-zig/src/main.zig` (`phantom_ksm_advise_mergeable`) | working; raw `madvise(MADV_MERGEABLE)` syscall |
| NUMA (`numa` feature) | `memory-zig/src/main.zig` + `memory-rs/src/lib.rs` (`NumaManager`) | working; `set_mempolicy` / `mmap`+`mbind` / `munmap`, no libnuma dependency |

## Feature gating

In `src/memory/discipline/memory-rs/Cargo.toml`:

- `default = ["numa"]`
- `numa = []` — gates `NumaManager`, its sysfs parsers (`parse_node_list`, `parse_cpumap`,
  `numa_info`), and the `phantom_numa_*` FFI declarations.

## How `BufferPool` works

`BufferPool::new(buffer_size, initial_capacity)` pre-allocates `initial_capacity`
`Vec<u8>` buffers of `buffer_size` bytes guarded by a `parking_lot::Mutex`. `get()` pops
from the pool (or allocates a fresh `Vec<u8>` if empty) and returns a `BufferGuard<'_>`
(`Deref`/`DerefMut` to `[u8]`). On `Drop`, the buffer is pushed back if its length
matches and the pool is below `capacity`; otherwise it is freed.

## Zig FFI surface (`memory-zig/src/main.zig`)

`memory-rs/build.rs` compiles `../memory-zig/src/main.zig` with Zig 0.16+ into
`libphantom_memory.a` (`-fPIC -target x86_64-linux-gnu -O ReleaseFast`) and links it
statically. Exported symbols:

- `phantom_numa_bind_node(node: c_int) -> c_int` — `set_mempolicy(MPOL_BIND, ...)`
- `phantom_numa_alloc_on_node(size: usize, node: c_int) -> ?*anyopaque` — page-aligned `mmap` + `mbind(MPOL_BIND, ...)`
- `phantom_numa_free(start: ?*anyopaque, size: usize)` — page-aligned `munmap`
- `phantom_ksm_advise_mergeable(addr: ?*anyopaque, len: usize) -> c_int` — `madvise(MADV_MERGEABLE)`

Safety contract: `NumaManager::free(ptr, size)` and `advise_ksm_mergeable(addr, len)` are
`pub unsafe fn`; callers must uphold pointer validity and matching sizes.

## Where it is actually used

- `commands/benchmark.rs`: consumer of `BufferPool`.
- `execution-rs`: `set_cpu_affinity` and (under `feature = "numa"`)
  `NumaManager::bind_node` from `HardwareProfile`.

Image download, layer decompression, rootfs extraction, and the rest of the I/O path
use ordinary `Vec<u8>` / `Bytes` on the system allocator.

## Building

`cargo build` invokes `memory-rs/build.rs` automatically, which requires Zig 0.16+ on
`PATH`.
