# AGENTS.md - Phantom Fragment Development Guide

## Project Overview

Phantom Fragment is a high-performance container alternative using Linux kernel features (namespaces, seccomp, Landlock, cgroups). Codebase: Primarily Rust with Zig for low-level components (pre-fork pool, memory management).

## Build Commands

```bash
# Build all components
cargo build --release
cargo build --workspace

# Build specific package
cargo build --package phantom-cli
cargo build --package execution-rs

# Check without building
cargo check --workspace

# Build Zig components (build.rs invokes zig automatically; standalone memory build below)
cd src/memory/discipline/memory-zig && zig build
```

## Test Commands

**Never run `cargo test --workspace` locally** — `execution-rs` tests initialise the
zygote pool and hang where the pool cannot be created. CI uses
`cargo nextest run --locked --workspace --profile ci` instead. Run per-package:

```bash
# CLI suite (106 tests, 1 ignored)
cargo test -p phantom

# Single test by name
cargo test -p phantom test_pool_session_natural_exit

# Other crates with tests
cargo test -p oci-registry-rs   # 24 tests
cargo test -p checkpoint-rs     # 35 tests
cargo test -p integration-tests # ~27 tests

# With output
cargo test -p phantom -- --nocapture
```

`--test-threads=2` is deliberate for the CLI suite: several tests fork and one
manipulates the process's own namespaces.

Requirements: `zig` on PATH (`memory-rs`/`zygote-rs` build Zig libs in `build.rs`);
`libseccomp` headers or, on Void, `LIBRARY_PATH=/tmp/opencode/lib` pointing at a
`libseccomp.so` symlink to the runtime `.so.2`; unprivileged userns for namespace
tests (Landlock/BPF-LSM tests self-skip when unavailable).

Covered: uid/gid maps, profile→seccomp, engine selection, chroot visibility,
`/proc` PID 1 reaper, tmpfs `/tmp`, no-route with networking disabled, hardened
write denied, signal forwarding, exit codes, warm daemon protocol + client-owned
pty, checkpoint/restore round-trips, storage round-trips. Not covered: non-root
image `USER`, BPF-LSM attachment (needs root), real password `sudo`. CI:
nextest workspace (ci profile), doctests, `cargo fmt --check`, `zig fmt --check`,
clippy `-D warnings` (warnings are errors; don't add `#[allow]` to get through).
Kernel-dependent tests must self-skip, not fail, when the feature is unavailable.

## Lint & Format Commands

```bash
# Format Rust code
cargo fmt

# Format Zig code
zig fmt src/memory/discipline/memory-zig/src/main.zig
zig fmt src/core/zygote-rs/src/zygote.zig

# Run Clippy
cargo clippy --workspace --all-targets -- -D warnings

# Check without building
cargo check --workspace
```

## Code Style Guidelines

### Rust

**Imports:** Group by external crates first, then internal modules.

```rust
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

use crate::executor::BuildContext;
use types_rs::PhantomError;
```

**Naming:**
- Types/Structs: `PascalCase` (`AdaptiveEngine`, `SecurityPolicy`)
- Functions/Methods: `snake_case` (`select_mode`, `apply_seccomp`)
- Constants: `SCREAMING_SNAKE_CASE` (`PHANTOM_ERROR_SUCCESS`)
- Modules: `snake_case` (`bpf_loader`, `task_analyzer`)
- Crates: `kebab-case` (`execution-rs`, `image-puller`)

**Error Handling:** Use `anyhow::Result` for application code, `thiserror` for custom errors.

```rust
#[derive(Error, Debug)]
pub enum BpfError {
    #[error("BPF-LSM not supported")]
    NotSupported,
    #[error("Failed to load policy: {0}")]
    LoadPolicy(String),
}
```

**Structs:** Use `#[derive]` attributes. Implement `Default` where sensible.

```rust
#[derive(Debug, Clone, Default)]
pub struct RiskProfile {
    pub network_access: bool,
    pub file_write: bool,
    pub privileged_ops: bool,
    pub untrusted_source: bool,
}
```

**Documentation:** Use `//!` for crate-level docs, `///` for public items.

```rust
/// Adaptive Execution Engine
/// 
/// Automatically selects the optimal execution mode based on workload risk.
pub struct AdaptiveEngine { ... }
```

**Tests:** Place unit tests in same file with `#[cfg(test)]` module.

```rust
#[cfg(test)]
mod tests {
    use super::*;
    
    #[test]
    fn test_capability_detection() {
        let loader = BpfProgramLoader::new();
        assert!(loader.is_ok());
    }
}
```

### Zig

**Exports:** Use `export fn` for C-compatible FFI with `c_int` returns.

```zig
export fn phantom_zygote_fork() c_int {
    // ...
}
```

**Naming:** `snake_case` for functions, `PascalCase` for types.

**Formatting:** Use `zig fmt`.

## Workspace Structure

```
src/
├── cli/phantom-cli/          # Main CLI binary
│   └── src/
│       ├── main.rs           # CLI entry point (~205 lines, command dispatch)
│       ├── commands/         # Modular command pattern (~25 modules)
│       │   ├── mod.rs
│       │   ├── run.rs        # Run command
│       │   ├── create.rs     # Create command
│       │   ├── list.rs       # List command
│       │   ├── logs.rs       # Logs command
│       │   ├── delete.rs     # Destroy command
│       │   ├── health.rs     # Health check
│       │   ├── metrics.rs    # Metrics
│       │   ├── warm.rs       # Warm pool + daemon
│       │   └── ...           # Other subcommands
│       ├── config.rs         # Config + PhantomPaths
│       ├── ui.rs             # Standardized UI output
│       ├── io_utils.rs       # Shared file I/O utilities
│       └── fragment_registry.rs
├── core/
│   ├── execution/execution-rs    # Adaptive execution engine
│   ├── types/types-rs            # Shared FFI-safe types
│   ├── zygote-rs                 # Pre-fork spawn pool (Zig)
│   ├── task-analyzer-rs          # Command analysis
│   ├── network-rs                # Network management
│   ├── compression-rs            # Compression utilities
│   ├── wasm-rs                   # WebAssembly execution
│   └── config-rs                 # Configuration handling
├── security/
│   ├── bpf-lsm/bpf-lsm-rs        # BPF-LSM integration
│   ├── orchestration/security-rs # Security manager
│   ├── policy-dsl-rs             # Policy DSL
│   ├── seccomp-rs                # Syscall filtering
│   ├── landlock-rs               # Filesystem sandboxing
│   ├── cgroups-rs                # Resource limits
│   └── capabilities-rs           # Linux capabilities
├── memory/
│   └── discipline/
│       ├── memory-rs             # Memory management (Rust)
│       └── memory-zig            # Low-level memory (Zig)
├── storage/
│   ├── image-store-rs            # Image storage
│   ├── oci-registry-rs           # OCI registry client
│   ├── storage-rs                # Storage abstraction
│   └── image-puller/             # Image pulling and rootfs setup
├── monitoring/
│   ├── metrics/metrics-rs        # Prometheus metrics
│   ├── health/health-rs          # Health checks
│   └── debug/debug-rs            # Debugging tools
└── tools/
    ├── integration-tests/        # Integration tests
    ├── phantom-build/            # Build tool
    └── phantom-migrate/          # Migration tool
```

## Key Patterns

**CLI Modular Architecture:** Commands are extracted into separate modules under `commands/`. Each subcommand implements an `exec` function. This reduces `main.rs` from ~2300 lines to ~205 lines.

```rust
// main.rs dispatches to command modules
match cli.command {
    Commands::Run { ... } => commands::run::exec(...).await?,
    Commands::List { all } => commands::list::exec(...)?,
    // ...
}

// commands/run.rs contains the implementation
pub async fn exec(...) -> Result<()> { ... }
```

**PhantomPaths:** Centralized path management in `config.rs` provides consistent paths for logs, volumes, registry, storage, and rootfs.

**UI Module:** Standardized output functions in `ui.rs` (info!, success!, error!, warn!, dimmed!).

**IO Utils:** Shared file I/O in `io_utils.rs` for tail_file, follow_file operations.

**Graceful Degradation:** Security features fall back silently if unsupported.

```rust
if let Err(_) = ctx.apply() {
    log::warn!("Failed to apply Landlock ruleset");
    return Ok(());  // Continue without Landlock
}
```

**FFI Pattern:** Zig exports C ABI, Rust links via `extern "C"`.

**Execution Modes (increasing isolation):** `Sandbox` < `Hardened`

## Commit Convention

Use Conventional Commits:
- `feat(scope): description`
- `fix(scope): description`
- `refactor(scope): description`
- `docs(scope): description`

## Requirements

- Rust 1.99.1 (pinned in `rust-toolchain.toml`)
- Zig 0.16+
- libseccomp development headers (`libseccomp-dev` on Debian/Ubuntu, `libseccomp-devel` on Fedora/RHEL)
- Linux kernel 5.13+ (for Landlock), 6.5+ recommended (for BPF-LSM)

## Languages Used

| Language | Files | Role |
|----------|-------|------|
| **Rust** | 69 | Primary implementation |
| **Zig** | 7 | Low-level memory / pre-fork pool (FFI to Rust) |
| **C** | 1 | BPF-LSM kernel program |
| **Shell** | 2 | Testing/benchmarking scripts |
| **Python** | 1 | Debug utility |

**FFI Integration:**
- `zygote-rs` → links `libzygote.a` (Zig)
- `memory-rs` → links `libphantom_memory.a` (Zig)
- `bpf-lsm-rs` → loads `monitor.o` (compiled C BPF)

## I/O System

| Component | Implementation | Notes |
|-----------|----------------|-------|
| File I/O | `std::fs` + `tokio::fs` | Sync for storage, async for network |
| Network I/O | `reqwest` + `tokio` | HTTP client for OCI registry |

**Note:** No separate I/O crate. Using std::fs for sync operations (storage), tokio::fs for async (network).
io_uring is NOT implemented - uses standard tokio async I/O.

## Binaries & Linking

**Compiled Binaries:**
| Binary | Size | Location |
|--------|------|----------|
| `phantom` | 8.7MB | `target/release/phantom` |

**Unified CLI**: `phantom` includes all subcommands: `run`, `create`, `list`, `logs`, `destroy`, `health`, `metrics`, `warm`, `clean`, `search`, `images`, `network`, `profile`, `inspect`, `update`, `restart`, `monitor`, `benchmark`, `volume`, `security`, `debug`, `stop`, `build`, `migrate`.

**Current Linking:** Dynamic (glibc, OpenSSL, libseccomp)

**Recommendation:** Statically link OpenSSL and libseccomp for portability:
```toml
# In Cargo.toml
openssl = { version = "0.10", features = ["vendored"] }
libseccomp = { version = "0.3", features = ["static"] }
```

## Test Coverage

| Status | Count |
|--------|-------|
| Passed | 103+ |
| Failed | 0 |
| Ignored | 2 |

**Packages Without Tests:** landlock-rs, memory-rs, types-rs, zygote-rs, network-rs, compression-rs, config-rs

**Known Issue:** `execution-rs` tests hang due to zygote pool initialization in test environment.

## Fragment Profiles (phantom.toml)

Canonical reference: `docs/CONFIGURATION_GUIDE.md`. Summary: config is discovered via
`$PHANTOM_CONFIG`, else `~/.phantom/config.toml`, else `/etc/phantom/config.toml`
(**no project-local `phantom.toml` lookup**); `--config <path>` overrides. Profiles
(`[profiles.<name>]`) set `isolation` ("sandbox"/"hardened"/"wasm"), `network`,
`file_write`, `memory_mb`, `cpu_count`, `cpu_affinity`, `numa_node`, `seccomp_rules`.
Unknown keys are silently ignored (no `deny_unknown_fields`). `[services.<name>]`
compose-style definitions also live in the same file (see the guide; note the
discovered-config merge currently drops `[services.*]` — known gap).

## Execution Tiers

Two start tiers, plus one persistence feature that is not a tier:

- **Cold** — build the sandbox, run the command, tear down.
- **Warm (mother fragment)** — build the sandbox once at pool creation, then `fork` + `exec`
  per command.
- **Fragment save/resume (sessions)** — keep a sandboxed fragment between commands so work
  survives; with rung-2 checkpoint, across daemon death and host reboot too. See below.

### What "warm" means (read this before touching warm)

"Warm" is an umbrella term, not one mechanism. Two methods are in the tree:

| Method | What is kept | What a start does | Implemented? |
|---|---|---|---|
| **Mother fragment** | a live, already-sandboxed process; the pool's upper (`layers/pool-<image>`) is shared by all commands in the pool | `fork` + `exec` inside the sandbox it built once | ✅ yes, `--warm` |
| **Artifact / cache** | files: layers, rootfs, build outputs | the full cold path, with less I/O work | ⚠️ partial: images and rootfs only |

Storage tiers (cold runs and sessions; see
`docs/architecture/components/warm-exec-v2.md`):
- Cold run: per-run upper (`layers/run-<ts>`, capped by `--upper-size`, default 512 MiB) — removed on exit.
- Session: on-disk layer (`layers/session-<name>`), visible at `~/.phantom/layers/session-<name>/upper` while alive, removed on `session kill`/exit.
- Read-only profile: the image is bind-mounted read-only into the merged view.
- In all tiers the image itself is never modified by a run or a session.

Rules that follow, and that docs and comments must not break:

- **Resume is not a start tier.** It keeps a fragment so work survives; it does not make a
  fresh command start faster. At ~9–11 ms cold there is little start latency left to sell.
- **A saved fragment is a live sandbox, not a snapshot.** Live/frozen fragments do not
  survive the daemon or the host; only an explicit `session checkpoint` bundle
  (`~/.phantom/checkpoints/<name>/`) does. A `SIGSTOP`ped or cgroup-frozen fragment is
  still a task with an address space, not a stored image — until checkpointed.
- **`--zygote` is a pre-fork spawn accelerator, not resume.** `src/core/zygote-rs` keeps idle
  processes and forks a grandchild per request (`fork`/`clone` + `execve`), applying
  `CLONE_NEWNS`, a bind-mounted rootfs and `pivot_root`. It applies no user/PID/net
  namespace, no seccomp, no Landlock and no capability drop, and it is skipped whenever a
  security policy is requested. The name is historical: do not describe it as frozen-state
  activation or as the resume feature.
- **An artifact is not a snapshot.** The artifact/cache method stores files, not process
  state. It makes the cold path cheaper; it does not skip it.
- **Firecracker-style snapshot restore belongs to resume**, not to artifact/cache and not to
  the mother.
- Do not describe `--warm` as a snapshot: the mother stays alive and is forked.

Canonical description: `docs/architecture/components/warm-exec-v2.md` (warm methods,
decisions D1-D16, and the resume design).

### Tier 1: Cold Start (Default)
- **Command**: `phantom run alpine <cmd>`
- **Mechanism**: Native engine (`engine/native.rs`): user/mount/PID/IPC/UTS namespaces, network ns when disabled, chroot, `/proc`, `/dev`, `/tmp`, then Landlock → capability drop → seccomp → `execve`. `--engine auto|native|bwrap` selects the backend; `bwrap` (`RootfsExecutor`) applies namespace isolation only and is never used for a profile that requires confinement.
- **Performance**: ~9–11 ms measured on this host (2026-12-23, release, 40 samples per
  run, medians 9.2/9.8/10.8 ms; re-measured after the 35-commit refactor pull — the earlier
  5.9 ms figure no longer holds); `--version` latency ~2.7–4.3 ms median (n=40)
- **Use Case**: Default, works reliably on all systems
- **Status**: ✅ **Production Ready**

### Tier 2: Warm Fragments / Mother Fragments
- **Command**: `phantom warm create alpine 3` then `phantom run --warm alpine <cmd>`
- **Mechanism**: The daemon forks one long-lived, pre-sandboxed "mother fragment" at startup. The mother applies cgroup, userns/mount ns, chroot, tmpfs, Landlock, caps and seccomp **once**, then serves each request by forking and `exec`ing the child over a daemon↔mother socketpair. The security profile is bound at pool creation (`warm create -p`), and a mismatched `PHANTOM_PROFILE` is refused.
- **Performance**: ~7.1 ms measured on this host (2026-12-23, release, pool of 1, n=30,
  medians 7.13/7.11 ms) — modestly faster than cold per run. Measured burst wall (16
  concurrent): pool of 1 samples 33/21 ms; cold baseline samples 20/20 ms; the wall is
  dominated by the cold fallbacks of the extra slots. `warm create` ~29 ms (single wall
  measurement); self-heal after a killed slot is unmeasured here.
- **Use Case**: Moving setup latency to pool-creation time, which only pays off when that setup is expensive (a large image or a heavy policy). For `alpine` it does not pay off today.
- **Status**: 🚧 **Beta/Experimental** - Mother is pre-sandboxed (Phase 3.4/3.5) with the cold namespace set and procfs; stdio is passed over the socket (a client-owned pty when interactive), signals are relayed and dead-client slots are reclaimed. One command per fragment at a time (D5).

### Not a tier: fragment save / resume (sessions)

- **Command**: `phantom session create|list|attach|pause|unpause|kill|checkpoint|restore|compact`
- **Idea**: a named fragment that outlives the command. Open a sandbox, `attach`, work,
  detach, come back to the same processes — not a fresh sandbox.
- **Three rungs, increasing cost and capability**:
  1. **Live + attach** — the fragment stays running; the client connects, proxies the pty
     and can disconnect without killing it. No snapshot; dies with the host daemon. Supported
     with per-session mother parallelism up to `--max-sessions` (default 16, set at `warm create`).
  2. **Pause / Freeze** — `phantom session pause <name>` and `unpause <name>` via cgroups v2
     `cgroup.freeze` (read-back verified): 0% CPU, stopped address space. Pause latency unmeasured on unprivileged host (requires delegated cgroups v2 permissions).
     Requires delegated cgroups v2 permissions. Idle sessions can freeze automatically via `--freeze-after <secs>`.
  3. **Checkpoint** — Rootless zero-CRIU dump to disk (`src/core/checkpoint-rs`): process
     tree, memory pages, FDs (pipes, memfd, TTY, `AF_UNIX`, `TCP_REPAIR` TCP/IPv6) and the
     session upper layer, in `~/.phantom/checkpoints/<name>/`. Survives reboot, is
     copyable, and restore re-applies sandbox confinement (no-new-privs, capability drop,
     Landlock, seccomp) before resuming threads. Supports incremental deltas (`--parent`,
     `session compact`) and process trees (`--tree`). Linux x86_64, kernel 5.6+
     (`pidfd_getfd`); restore latency unmeasured on this host. The bundle carries the
     fragment's seccomp and Landlock state, so it is trusted input. See
     `docs/architecture/components/checkpoint-restore-v1.md`.
- **Storage**: sessions are isolated — each has its own on-disk layer
  (`layers/session-<name>/upper`), removed on `session kill` or when the command exits;
  the image is untouched.
- **Why it is worth doing**: persistence, not latency — a shell with history, a REPL with
  state, a debugger mid-breakpoint, a long build. Then density: stopped address spaces rather
  than active CPU consumers.
- **Status**: 🚧 **Beta/Partial (Rungs 1 + 1.5 + 2 implemented)**. Live execution, detach/attach,
  PTY scrollback (64 KiB), pause/unpause via cgroup v2 freezer, and rootless zero-CRIU checkpoint/restore to disk are implemented. Checkpoint is Linux x86_64, kernel 5.6+; bundles are trusted input. `--zygote` is unrelated.

### Current Implementation Status

| Tier | Command | Status | Performance |
|------|---------|--------|-------------|
| **Cold** | `phantom run alpine` | ✅ Working | ~9–11 ms measured on this host (2026-12-23, release, 40 samples ×3) |
| **Warm** | `phantom run --warm alpine` | 🚧 Beta/Experimental | ~7.1 ms measured on this host; burst wall samples: pool of 1 33/21 ms vs cold 20/20 ms; falls back to cold if no slot is free |
| **Resume / sessions** | `phantom session <cmd>` | 🚧 Beta/Partial | Rung 1 (attach/detach) + Rung 1.5 (pause/unpause: latency unmeasured on unprivileged host; 16 sessions in ~30–40 ms on 1 daemon; up to `max_sessions` per daemon) + Rung 2 checkpoint/restore (restore latency unmeasured) |
| **`--zygote` spawn accelerator** | `phantom run --zygote alpine` | 🚧 Beta/Experimental | Sub-ms spawn in benchmarks; no security stack; falls back to cold |

**Note**: `--zygote` is a pre-fork spawn accelerator wired into `phantom run --zygote`. It
falls back to cold when the pool cannot be initialised, applies no security stack, and is
skipped when a policy is requested. It has nothing to do with fragment save/resume;
resume is implemented as sessions (rungs 1, 1.5 and 2 — see above), not via `--zygote`. The warm fragment daemon (Tier 2) is in beta/experimental
status: Phase 1 correctness (chroot, security stack, setsid, health probe, Landlock TSYNC)
and Phase 3.4/3.5 (pre-sandboxed mother fragment, profile binding) have landed; stdio
handoff (D2), a client-owned pty (D15), the cold namespace set plus procfs (D16), signal
relay and slot-lease reclaim are implemented. Per-session mother parallelism supports concurrent execution per daemon, bounded by `max_sessions` (default 16, set at `warm create`). Semi-mother remains open.

See `docs/architecture/components/warm-exec-v2.md` for full implementation details.

## Key Functions by Module

**Execution (execution-rs):**
- `select_mode()` - Chooses Sandbox/Hardened based on risk
- `AdaptiveEngine::new()` - Initializes execution engine

**Security:**
- `apply_seccomp()` - Syscall filtering
- `apply_landlock()` - Filesystem sandboxing
- `BpfLsmSecurity::load_bpf_bytecode()` - BPF-LSM loading

**Memory / pre-fork pool (Zig FFI):**
- `phantom_zygote_pool_create()` - Initialize the pre-fork pool with the given size
- `phantom_zygote_fork()` - Fast process spawn (`fork`/`clone` + `execve`)
- `phantom_numa_available()` - NUMA support check

---

## Subsystem Status Map

> Last Updated: November 2026
> This section tracks completion status of all subsystems.

### Summary

| Category | Total | Complete | Partial | Broken |
|----------|-------|----------|---------|--------|
| **Core** | 8 | 7 | 1 | 0 |
| **Security** | 7 | 6 | 1 | 0 |
| **Storage** | 4 | 4 | 0 | 0 |
| **Monitoring** | 3 | 2 | 1 | 0 |
| **Memory** | 2 | 2 | 0 | 0 |
| **CLI** | 27 | 25 | 2 | 0 |
| **Tools** | 4 | 4 | 0 | 0 |
| **Total** | **55** | **49 (89%)** | **6 (11%)** | **0 (0%)** |

### Core Subsystems

| Subsystem | Status | Notes |
|-----------|--------|-------|
| **execution-rs** | ✅ Complete | Adaptive engine, 3 modes (Sandbox/Hardened/Wasm) |
| **types-rs** | ✅ Complete | FFI-safe types, no_std crate |
| **zygote-rs** | ⚠️ Partial | Zig pre-fork spawn accelerator behind `--zygote`: sub-ms spawn in benchmarks, but no seccomp/Landlock/caps, and not a sandbox. Unrelated to fragment save/resume |
| **task-analyzer-rs** | ✅ Complete | Component detection, memory estimation |
| **network-rs** | ✅ Complete | Loopback auto-start implemented for new network namespaces |
| **compression-rs** | ✅ Complete | Zstd/Gzip/LZ4 |
| **wasm-rs** | ✅ Complete | Wasmtime, limited network isolation |
| **config-rs** | ✅ Complete | TOML config, minimal validation |

### Security Subsystems

| Subsystem | Status | Notes |
|-----------|--------|-------|
| **seccomp-rs** | ✅ Complete | Multiple profiles, libseccomp |
| **landlock-rs** | ✅ Complete | Filesystem sandboxing, kernel 5.13+ |
| **cgroups-rs** | ✅ Complete | Full cgroup v2, user slice auto-detection |
| **capabilities-rs** | ✅ Complete | Capability dropping |
| **policy-dsl-rs** | ✅ Complete | YAML → seccomp/landlock compilation |
| **bpf-lsm-rs** | ⚠️ Partial | Requires kernel 5.7+, CAP_SYS_ADMIN (graceful fallback) |
| **security-rs** | ✅ Complete | Central orchestrator |

### Storage Subsystems

| Subsystem | Status | Notes |
|-----------|--------|-------|
| **storage-rs** | ✅ Complete | CAS with compression, GC |
| **image-store-rs** | ✅ Complete | LRU eviction, deduplication |
| **oci-registry-rs** | ✅ Complete | Full OCI client |
| **image-puller** | ✅ Complete | Pull → extract → execute |

### Monitoring Subsystems

| Subsystem | Status | Notes |
|-----------|--------|-------|
| **metrics-rs** | ✅ Complete | Prometheus metrics |
| **health-rs** | ✅ Complete | Health checks |
| **debug-rs** | ⚠️ Partial | Inspector/Monitor work, GDB/Delve are stubs |

### Memory Subsystems

| Subsystem | Status | Notes |
|-----------|--------|-------|
| **memory-rs** | ✅ Complete | Rust FFI wrapper |
| **memory-zig** | ✅ Complete | Zig implementation, buffer pool, NUMA |

### CLI Commands (28 total)

| Status | Count | Commands |
|--------|-------|----------|
| **Complete** | 25 | run, create, delete, list, logs, health, metrics, clean, search, images, network, profile, inspect, update, restart, monitor, benchmark, volume, debug, stop, status, explain, build, migrate, registry |
| **Partial** | 3 | warm (Phase 1 + 3.4/3.5 mother landed; stdio/pty/namespaces/signals/lease reclaim done), session (create, list, attach, pause, unpause, kill, checkpoint, restore, compact), security scan (placeholder) |
| **Minimal** | 0 | — |

### Tools

| Tool | Status | Notes |
|------|--------|-------|
| **integration-tests** | ✅ Active | 100+ tests |
| **phantom-build** | ✅ Active | Multi-stage builds |
| **phantom-migrate** | ✅ Active | Docker/Podman migration |

### Execution Status

| Tier | Command | Status | Performance |
|------|---------|--------|-------------|
| **Cold** | `phantom run alpine` | ✅ Working | ~9–11 ms measured on this host (2026-12-23) |
| **Warm** | `phantom run --warm` | ⚠️ Beta | ~7.1 ms measured on this host; burst wall samples: pool of 1 33/21 ms vs cold 20/20 ms |
| **Resume / sessions** | `phantom session` | 🚧 Beta/Partial | Rungs 1 + 1.5 + 2 implemented (attach + pause/unpause + checkpoint/restore); restore latency unmeasured |
| **`--zygote` spawn accelerator** | `phantom run --zygote` | ⚠️ Beta | Sub-ms spawn (benchmarks); no security stack; falls back to cold |

### Known Issues

1. **bpf-lsm-rs**: Requires kernel 5.7+ and CAP_SYS_ADMIN
2. **debug-rs**: GDB/Delve attachment are stubs
3. **warm**: Daemon stability issues, IPC problems
4. **execution-rs**: Tests may hang due to zygote pool init

### Performance Reality

| Feature | Target | Actual | Notes |
|---------|--------|--------|-------|
| Cold start (Sandbox) | <25ms | ~9–11 ms | Measured on this host (2026-12-23, release, 40 samples ×3, medians 9.2/9.8/10.8 ms); Default mode |
| Cold start (Hardened) | <60ms | ~10 ms | Same path as Sandbox; hardened not separately measured on this host |
| Warm start | <1ms | ~7.1 ms | Measured on this host (2026-12-23, pool of 1, n=30); modestly faster than cold per run, burst wall dominated by cold fallbacks |
| Overlay mount + umount | — | 0.17 ms tmpfs / 0.11 ms disk | Measured on this host (2026-12-23, fragment user+mount ns, incl. mkdirs, 100 iters) |
| `--version` | — | ~2.7–4.3 ms | Measured on this host (2026-12-23, n=40) |
| Fuse-overlayfs cold (`--overlay`) | — | ~24 ms | Measured on this host (2026-12-23, n=20, binary cached); ~2.4× slower than native kernel overlay |
| Overlay write throughput (tmpfs upper) | — | ~1 GB/s | Measured on this host (2026-12-23): 100 MB `dd` to `/bigfile` in fragment ~92–107 ms, same as plain tmpfs in-fragment |
| `--zygote` spawn | <1ms | <1ms | Spawn only; no sandbox applied, skipped when a policy is set |
| Fragment resume (sessions) | — | 🚧 Beta/Partial | Rungs 1 + 1.5 + 2 (attach + pause + checkpoint/restore) working; restore latency unmeasured |


---

# Contributing to Phantom Fragment

Thank you for your interest in contributing to Phantom Fragment! This document provides guidelines for contributing.

## Quick Start

```bash
# Clone the repository
git clone https://github.com/Intro0siddiqui/Phantom-Fragment.git
cd Phantom-Fragment

# Build all components
cargo build --release

# Run tests (per-package; never --workspace locally, see Test Commands above)
cargo test -p phantom
```

## Development Setup

### Prerequisites

- **Rust**: 1.99.1 (pinned in `rust-toolchain.toml`)
- **Zig**: 0.16+ (for memory modules and the pre-fork pool)
- **libseccomp headers**: `libseccomp-dev` on Debian/Ubuntu, `libseccomp-devel` on Fedora/RHEL
- **Linux**: Kernel 3.x+ (6.5+ for Landlock/BPF)

### Building

```bash
# Build Rust components
cargo build --release

# Build Zig memory module
cd src/memory/discipline/memory-zig
zig build
```

### Running Tests

```bash
# Per-package (never --workspace locally; see Test Commands above)
cargo test -p phantom
cargo test -p checkpoint-rs

# Specific package
cargo test --package memory-rs

# With output
cargo test -p phantom -- --nocapture
```

## Code Structure

```
src/
├── cli/              # CLI binary (phantom-cli)
├── core/             # Core engine (execution, driver, types)
├── memory/           # Memory management (Zig + Rust)
├── security/         # Security (seccomp, landlock, capabilities)
├── monitoring/       # Metrics and observability
```

## Coding Guidelines

### Rust

- Follow [Rust API Guidelines](https://rust-lang.github.io/api-guidelines/)
- Use `cargo fmt` before committing
- Use `cargo clippy` to catch common issues
- Document public APIs with rustdoc

### Zig

- Follow Zig style guide
- Export C-compatible functions with `pub export fn`
- Gate debug prints behind `const DEBUG = false`
- Use `zig fmt` before committing

### Commit Messages

Follow [Conventional Commits](https://www.conventionalcommits.org/):

```
feat(io): add batch_write_fast for 3GB/s throughput
fix(cli): handle missing config file gracefully
docs(readme): update performance benchmarks
refactor(security): consolidate policy loading
```

## Pull Request Process

1. **Fork** the repository
2. **Create** a feature branch: `git checkout -b feat/my-feature`
3. **Make** your changes
4. **Test** thoroughly: `cargo test -p phantom` (per-package; never `--workspace` locally)
5. **Format** code: `cargo fmt && zig fmt src/memory/**/*.zig`
6. **Commit** with descriptive message
7. **Push** and create Pull Request

### PR Checklist

- [ ] Tests pass (`cargo test -p phantom`, per-package — never `--workspace` locally)
- [ ] Code formatted (`cargo fmt`)
- [ ] No clippy warnings (`cargo clippy`)
- [ ] Documentation updated if needed
- [ ] CHANGELOG.md updated for significant changes

## Areas for Contribution

### Good First Issues
- Documentation improvements
- Test coverage
- Error message improvements

### Intermediate
- Performance optimizations
- New CLI commands
- Security policy enhancements

### Advanced
- I/O subsystem improvements (Zig)
- Memory management (Zig)
- Kernel feature integration

## Getting Help

- Open an issue for bugs or feature requests
- Discussions for questions and ideas

## License

By contributing, you agree that your contributions will be licensed under the GNU General Public License v2.0 or later (`GPL-2.0-or-later`).
