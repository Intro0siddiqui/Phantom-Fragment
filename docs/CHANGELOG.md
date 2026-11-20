# Changelog

All notable changes to Phantom Fragment are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Numbers in older entries have been corrected where they were never measured. Where a
claim could not be verified it is marked `unmeasured` rather than repeated.

## [Unreleased]

### Added
- **Named sandboxed sessions** (`phantom session create|list|attach|pause|unpause|kill`):
  Persistent named fragment sessions that keep running after client disconnect.
  - Explicit session pause and unpause verbs (`phantom session pause <name>` / `unpause <name>`)
    using cgroups v2 `cgroup.freeze` with read-back verification (latency unmeasured on unprivileged host; requires cgroup v2 freezer delegation).
  - Concurrent connection handling in warm daemon (`Arc<DaemonState>`), allowing
    attach, list, pause, unpause, and health requests without blocking on running commands.
  - Protocol v2 with `Attach`, `Detach`, `SessionList`, `SessionListResponse`, `Resize`,
    `Freeze`, and `Unfreeze` message types.
  - Daemon-owned PTY allocation with 64 KiB bounded ring buffer scrollback replay upon reattach.
  - Out-of-band PTY byte relay stream passed via SCM_RIGHTS.
  - Atomic per-session file registry in `<base>/sessions/<name>.json` with advisory file locking.
  - Idle freeze support via cgroups v2 `cgroup.freeze` (`--freeze-after <secs>`) when cgroup
    delegation is available. Checkpoint / disk persistence is absent.

### Fixed
- **Host PID translation**: mother translates namespace PID to host PID via `pidfd` / `/proc/self/fdinfo/<fd>`
  so `phantom session kill` and process liveliness checks target the real host command PID.
- **Session image recording**: `DaemonConfig.image` preserves the actual container image (e.g. `alpine`)
  rather than the security profile name (`sandbox`), ensuring proper pool path resolution on exit.
- **Session-aware pool lease**: session slots record the daemon PID as the lease holder in `FragmentPoolMeta.sessions`,
  preventing normal `phantom run --warm` from stealing or prematurely reclaiming active session slots.
- **Kill via daemon**: `phantom session kill` signals the supervising daemon over socket before direct host
  signaling, cleanly closing pty descriptors and cgroups.
- **Native cold engine** (`engine/native.rs`): user/mount/PID/IPC/UTS namespaces, network
  namespace when disabled, private root, `/proc`, `/tmp`, `/dev`, then Landlock,
  capability drop and seccomp in the command child immediately before `execve`. Default
  for image runs; ~3.1 ms measured.
- **`--engine auto|native|bwrap`** with classified fallback: `Unsupported` (namespace or
  mount primitive unavailable) may fall back to bwrap in `auto`; a Landlock, seccomp,
  capability or exec failure is `Fatal` and never falls back, and a profile that requires
  confinement never falls back.
- **Shared security stack** (`engine/sandbox.rs`) used by both the native engine and the
  warm mother, replacing the warm-only copy.
- **Pre-sandboxed mother fragment**: the warm mother applies cgroup, namespaces, chroot,
  tmpfs, Landlock, caps and seccomp once at pool fill; each request is a `fork` + `exec`.
- **Profile binding for warm pools**: a request whose `PHANTOM_PROFILE` differs from the
  pool's profile is a hard error instead of a silent fallback to cold.

### Changed
- **Mother concurrency (B1)**: warm daemon spawns dedicated mother processes per session
  with per-session socket pairs, waiter threads, and cgroup naming (`phantom_warm_mother_<daemon_id>_<session>`),
  supporting concurrent sessions per daemon bounded by `--max-sessions` (set at `warm create`, default 16).
  Measured performance (isolated daemon harness, single-slot daemon, debug build, 4 runs; values are min–max):
  - 16 concurrent Exec RPCs to one daemon: ~18–23 ms total (~1.1–1.4 ms per RPC).
  - 16 sessions created on 1 daemon: ~32–40 ms total (~2.0–2.5 ms per session).
  - Pause/unpause latency: unmeasured on unprivileged host (requires delegated cgroups v2).
  - Attach while 15 other sessions run: ~0.2–0.5 ms (same runs).
- **Execution taxonomy**: two start tiers, cold and warm (mother fragment), plus one
  persistence feature (sessions) that is not a tier. Sessions implement live execution +
  `attach` (rung 1) and idle/manual `pause` (rung 1.5); checkpoint/restore (rung 2) remains absent.
  `--zygote` is described as what it is, a pre-fork spawn accelerator with a historical
  name: not frozen-state activation, not resume, and not a sandbox (no user/PID/net
  namespace, no seccomp, no Landlock, no capability drop; skipped when a policy is set).
- **Cold start**: `ImagePuller::with_config` built a registry client (TLS roots) and an
  image store on every run, ~23 ms, even for an already-extracted rootfs. Both are now
  built inside `pull()`; cold fell from 39 ms.
- **CLI startup**: `#[tokio::main]` built a multi-thread runtime (one worker per core)
  before the command was parsed, though every command before dispatch is sequential and
  the warm daemon builds its own runtime. The CLI now runs on a current-thread runtime:
  `--version` 6.9 → 1.2 ms, cold 14 → 3.1 ms, warm 12 → 3.1 ms. Warm no longer has a
  measurable single-run margin over cold, though removing hot-path pool fsync brings a
  16-command burst to 11.8 ms (1 slot) / 10.9 ms (4 slots) versus 12.6 ms cold.
- **Zig 0.16 migration**: native memory and zygote libraries target the Zig 0.16 std API;
  build scripts fail fast when Zig is missing or older than 0.16.
- **Versioning**: `[workspace.package] version` is the single source of truth, so
  `phantom --version`, the workspace crates and this changelog agree.
- **BPF-LSM privilege prompt**: choosing sudo now re-execs the CLI under `sudo` with
  `HOME` preserved. `run` no longer reports BPF-LSM as "active" when no program is
  attached.

### Fixed
- **warm**: `clone3` denied by the hardened seccomp profile broke modern glibc; the
  filter now returns `ENOSYS`.
- **warm**: `warm remove` left daemons running.
- **warm**: the mother did not `chroot` into the image rootfs.
- **network-rs**: automatic loopback interface startup when creating network namespaces.
- **phantom-build**: command injection when constructing `bwrap` arguments for build
  steps.

### Removed
- **MCP server**: the integration was removed. Any `mcp` subcommand, config key or doc
  reference is stale.

## [3.1.0] - 2025-12-09

### Changed
- Documentation updated to describe standard Rust I/O. The previously claimed
  "2.2 GB/s write / 6.2 GB/s read" was never measured and has been dropped.

## [3.0.0] - 2025-11-30

### Added
- Rust + Zig implementation, replacing the Go codebase.
- CLI lifecycle commands, fragment registry, BPF capability detection, NUMA binding with
  UMA fallback, PSI monitoring.

### Changed
- Binary size: 47 MB (Go) → ~19 MB (Rust, dynamically linked). The earlier 3.6 MB figure
  was wrong.
- Cold start: measured ~32 ms on the development machine. The earlier ~7 ms figure was
  never reproduced; it is roughly `phantom --version` (9 ms) and excludes container work.

## [2.0.0] - 2025-11-15

### Added
- Zig implementations of the memory and I/O paths, with Rust FFI bindings.

### Changed
- Memory management moved from Go to Zig.

### Notes
- This release advertised an io_uring fast path with SQPOLL/IOPOLL. There is no io_uring
  code in the current tree; the I/O path is `std::fs` / `tokio::fs`.

## [1.0.0] - 2025-10-01

### Added
- Initial Go implementation: basic container isolation, seccomp, capabilities, Landlock,
  and an MCP server (since removed).

---

## Migration Notes

### From 2.x to 3.x
- Binary renamed: `phantom-fragment` → `phantom`.
- Configuration format unchanged.
- The MCP server was removed; there is no replacement protocol.

### From Go (1.x) to Rust/Zig (2.x+)
- Complete rewrite, not backwards compatible.
- New CLI interface and configuration format.
