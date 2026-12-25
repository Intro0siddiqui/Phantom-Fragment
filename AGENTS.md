# AGENTS.md - Phantom Fragment Development Guide

## Project Overview

Phantom Fragment is a high-performance Linux container alternative using namespaces,
seccomp, Landlock, and cgroups v2. The codebase is primarily Rust (edition 2024, MSRV
`1.99.1`, pinned in `rust-toolchain.toml`) with Zig `0.17.1` for low-level components
(pre-fork pool, memory management, checkpoint parasite/restorer, kernel helpers, and
standalone eBPF-LSM helper).

- **License**: `GPL-2.0-or-later` (workspace and all crates)
- **Main binary**: `phantom` (package in `src/cli/phantom-cli/`, ~5.91 MiB stripped
  release default build as of commit `871b60a`)
- **Networking / TLS**: `reqwest` uses `rustls` (no runtime OpenSSL dependency)
- **Release profile**: `opt-level = "z"`, `lto = "fat"`, `codegen-units = 1`,
  `strip = true`, `panic = "abort"` (with `opt-level = 3` overrides for `flate2`,
  `sha2`, and `checkpoint-rs`)

## Build Commands

```bash
# Default release build (no optional debug/migrate/scanner tools)
cargo build --release -p phantom

# Build with all optional CLI tools
cargo build --release -p phantom --features full

# Build entire workspace / check without building
cargo build --workspace
cargo check --workspace

# Build standalone Zig components
cd src/memory/discipline/memory-zig && zig build
cd src/security/bpf-lsm/bpf-lsm-zig && zig build -Doptimize=ReleaseSmall
```

### Optional Cargo Features (`src/cli/phantom-cli/Cargo.toml`)

| Feature | Enables | Notes |
|---|---|---|
| `default` | `[]` | Slim binary; **zero `regex` and zero `aya`** in default `phantom` |
| `debug` | `dep:phantom-debug` | `phantom debug` tooling |
| `migrate` | `dep:phantom-migrate` | Docker/Podman migration |
| `scanner` | `dep:security-scanner` | Vulnerability scanner |
| `full` | `["debug", "migrate", "scanner"]` | All optional CLI tools |
| `wasm` | `["execution-rs/wasm"]` | WebAssembly execution support |

Note: `aya` is optional on `security-rs` behind its `bpf-lsm` feature and is not pulled
into default `phantom`.

## Test Commands

**Never run `cargo test --workspace` locally** — `execution-rs` tests initialize the
zygote pool and hang where the pool cannot be created. CI uses
`cargo nextest run --locked --workspace --profile ci`. Run per-package:

```bash
cargo test -p phantom
cargo test -p phantom test_pool_session_natural_exit
cargo test -p oci-registry-rs
cargo test -p checkpoint-rs
cargo test -p integration-tests
cargo test -p phantom -- --nocapture

# Standalone Zig eBPF-LSM helper tests
cd src/security/bpf-lsm/bpf-lsm-zig && zig build test
```

Requirements:
- Rust `1.99.1` (`rust-toolchain.toml`, with `rustfmt` and `clippy`)
- Zig `0.17.1` on `PATH`
- `libseccomp` development headers (`libseccomp-dev` / `libseccomp-devel`)
- Linux kernel 5.13+ for Landlock, 5.6+ for checkpoint/restore (`pidfd_getfd`), 6.5+
  recommended for BPF-LSM
- Kernel-dependent tests must self-skip rather than fail when unavailable

## Lint & Format Commands

```bash
cargo fmt
cargo clippy --workspace --all-targets -- -D warnings
cargo check --workspace
zig fmt src/memory/discipline/memory-zig/src/main.zig
zig fmt src/core/zygote-rs/src/zygote.zig
zig fmt src/security/bpf-lsm/bpf-lsm-zig/src/*.zig
```

## Workspace Structure (29 members in root `Cargo.toml`)

```text
src/
├── cli/
│   └── phantom-cli/              # package name: `phantom` (main.rs ~302 lines)
│       └── src/
│           ├── commands/         # 26 command modules (+ mod.rs)
│           ├── daemon/warm/      # mod, protocol, state, handlers, mother, relay_loop, client
│           ├── engine/           # native.rs, sandbox.rs
│           ├── config.rs         # Config + PhantomPaths
│           ├── layer.rs          # Overlay/tmpfs/disk layer tiers
│           ├── session.rs        # Named session registry & locking
│           ├── volume_spec.rs    # Bind mount & named volume validation
│           └── healthcheck.rs    # Healthcheck config & restart policy
├── core/
│   ├── execution/execution-rs    # Adaptive execution engine
│   ├── types/types-rs            # Shared FFI-safe types
│   ├── wasm-rs                   # WebAssembly execution
│   ├── kernel-rs                 # Low-level kernel Zig/Rust helpers
│   ├── checkpoint-rs             # Rootless zero-CRIU checkpoint/restore (x86_64)
│   ├── zygote-rs                 # Pre-fork spawn accelerator (Zig; NOT a sandbox/resume)
│   ├── task-analyzer-rs          # Command analysis
│   ├── network-rs                # Network setup & port_forward.rs (TCP/UDP relay)
│   ├── compression-rs            # Zstd/Gzip/LZ4 compression
│   └── config-rs                 # Present on disk (not listed in workspace `members`)
├── security/
│   ├── bpf-lsm/bpf-lsm-rs        # Rust BPF-LSM integration (optional `aya`)
│   ├── bpf-lsm/bpf-lsm-zig       # Standalone zero-libbpf Zig 0.17.1 + C eBPF-LSM helper
│   ├── orchestration/security-rs # Security orchestrator
│   ├── policy-dsl-rs             # YAML policy DSL
│   ├── seccomp-rs                # Syscall filtering
│   ├── capabilities-rs           # Linux capability dropping
│   ├── cgroups-rs                # Native cgroup v2 resource limits & freezer
│   └── landlock-rs               # Filesystem sandboxing (TSYNC on ABI >= 8)
├── memory/discipline/
│   ├── memory-rs                 # Rust FFI wrapper
│   └── memory-zig                # Zig buffer pool / NUMA
├── storage/
│   ├── image-store-rs            # Image storage & LRU cache
│   ├── oci-registry-rs           # OCI registry client
│   ├── image-puller              # Pull, stamp-validated extract, user resolution
│   ├── storage-rs                # CAS storage abstraction
│   └── security-scanner          # Optional vulnerability scanner (`--features scanner`)
├── monitoring/
│   ├── metrics/metrics-rs        # Prometheus metrics
│   ├── health/health-rs          # Health probes (real wire codec)
│   └── debug/debug-rs            # Optional debugging library (`--features debug`)
└── tools/
    ├── integration-tests         # Integration test suite
    ├── phantom-build             # Native-namespace image builder (no `bwrap`)
    └── phantom-migrate           # Optional Docker/Podman migration (`--features migrate`)
```

`phantom-build` replaces external `bwrap` with native Linux namespaces in
`src/tools/phantom-build/src/sandbox.rs` (user/mount/PID/IPC/UTS namespaces, uid/gid
maps, fresh `/dev`/`/tmp`/`/proc`, chroot with rootfs `PATH` resolution, `pdeathsig`).

## Execution Tiers & Persistence

1. **Cold (`phantom run <image> <cmd>`)** — Native engine (`engine/native.rs`):
   user/mount/PID/IPC/UTS namespaces (+ net ns when disabled), chroot, `/proc`,
   `/dev`, `/tmp`, then Landlock → caps → seccomp → `execve`. ~9–11 ms measured
   (2026-12-23, release, `alpine`).
2. **Warm (`phantom run --warm <image> <cmd>`)** — Single-use pre-sandboxed mother
   fragments (`daemon/warm/`, `MotherPool`): sets up sandbox once at pool fill with
   isolated per-run `layers/warm-<image>-<daemon>-<seq>` overlays and cgroups, then
   `fork` + `exec` per request over Unix socket (`SCM_RIGHTS` FD handoff or client PTY)
   with async replenishment and transparent `POOL_BUSY_MARKER` cold fallback. Profile
   bound at pool creation (`PHANTOM_PROFILE`). ~6.4–7.1 ms measured (pool of 1).
3. **Sessions (`phantom session ...`)** — Not a start tier; persistence across
   disconnects:
   - Rung 1: live + `attach` (64 KiB PTY scrollback, per-session mother parallelism
     up to `--max-sessions`, default 16) + optional `--restart <no|on-failure|always>`
     auto-restart supervision (1s–30s backoff, 5-attempt cap, 60s healthy reset).
   - Rung 1.5: `pause`/`unpause` via cgroups v2 `cgroup.freeze` (read-back verified).
   - Rung 2: rootless zero-CRIU `checkpoint`/`restore`/`compact` (`checkpoint-rs`,
     Linux x86_64 kernel 5.6+, trusted-input bundles).

Rules:
- Resume is **not** a start tier.
- A live/frozen session is **not** a snapshot; only a checkpoint bundle survives reboot.
- `--zygote` was retired from `phantom-cli` (`src/core/zygote-rs` remains only for
  `execution-rs`); it is a pre-fork spawn accelerator with **no** security stack — never
  describe it as frozen-state activation or resume.
- See `docs/architecture/components/warm-exec-v2.md`,
  `docs/architecture/components/checkpoint-restore-v1.md`, and
  `docs/CONFIGURATION_GUIDE.md` for canonical details.

## Code Style & Commit Conventions

- **Rust**: group imports external-first then internal; `PascalCase` types,
  `snake_case` functions/modules, `SCREAMING_SNAKE_CASE` constants, `kebab-case`
  crates; `anyhow::Result` in apps, `thiserror` for typed errors; `//!` / `///`
  rustdoc; unit tests in `#[cfg(test)] mod tests`.
- **Zig**: `export fn` for C ABI returning `c_int`, `snake_case` functions,
  `PascalCase` types, format with `zig fmt`.
- **Error discipline**: do not add `#[allow]` to silence `clippy -D warnings`.
- **Commits**: Conventional Commits (`feat(scope): ...`, `fix(scope): ...`,
  `refactor(scope): ...`, `docs(scope): ...`, `chore(scope): ...`).
- **PR Checklist**: `cargo test -p phantom`, `cargo fmt`, `cargo clippy --workspace --all-targets -- -D warnings`,
  update docs and `docs/CHANGELOG.md` for notable changes.

## Known Issues

- `execution-rs` tests may hang locally due to zygote pool initialization.
- `bpf-lsm` attachment requires kernel 5.7+ and `CAP_SYS_ADMIN` (graceful fallback).
- `debug-rs` GDB/Delve attachment are stubs.
- `phantom-config` / discovered-config merge currently drops `[services.*]`.
- `phantom session pause` requires delegated cgroups v2 write access.
