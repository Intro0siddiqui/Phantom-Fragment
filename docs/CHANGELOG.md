# Changelog

All notable changes to Phantom Fragment are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Numbers in older entries have been corrected where they were never measured. Where a
claim could not be verified it is marked `unmeasured` rather than repeated.

## [Unreleased]

### Added & Changed
- **Unified on-demand supervisor, pure-`epoll` reactor, and `FragmentStore` unification** (`88f66108`..`c0869dc8`, 2027-01-02):
  - **Unified `FragmentStore`** (`88f66108`): retired legacy `FragmentRegistry` and unified fragment/session metadata under `~/.phantom/fragments/`.
  - **Single unified on-demand supervisor** (`49e52b1e`, `e1248130`, `6d6d6af5`, `278863dd`): replaced per-image `--internal-warm-daemon` processes, `DaemonSupervisor`, and `FragmentPool` (`fragment_pool.rs`) with a single on-demand `--internal-supervisor` listening on `supervisor.sock` (`PoolEnsure`/`PoolRemove`/`PoolList`, multi-image warm pools, idle auto-exit, and `ActiveExecGuard` protecting long oneshots). Wired `warm`, `run`, `services`, `session`, and Docker API `/exec/{id}/start` (`SessionExec`) onto the unified supervisor.
  - **Pure-`epoll` reactor** (`78803c23`, `278863dd`): replaced the supervisor's Tokio multi-thread runtime and per-session OS threads (`pty_drainer_loop`, `mother_waiter_loop`, `session_healthcheck_loop`) with a single-threaded Linux `epoll` + `timerfd` + `eventfd` event loop (`daemon/warm/reactor.rs`) and a bounded 4-thread `WorkerPool` (`catch_unwind` + poison-safe recovery), keeping supervisor thread count flat (~5 threads) regardless of session count.
  - **Runtime, API, and CLI fixes** (`1fc494bf`, `c0869dc8`):
    - Set `strip = "symbols"` in `[profile.release.package.phantom]` so Cargo emits `-C strip=symbols` (**8.03 MiB** default, **8.48 MiB** `--features docker-api`, both stripped).
    - Signaled unhealthy sessions via `pidfd_send_signal` (with `SIGKILL` mother fallback) so PID-namespace PID 1 does not ignore healthcheck `SIGTERM`.
    - Fixed live `phantom restart` to wait for supervisor teardown (with `SIGKILL` escalation) before recreating the session and to preserve metadata on failure.
    - Added separate stdout/stderr pipes and `KIND_STDERR` epoll draining for non-TTY sessions (`tty = false`) with Docker stream-1/2 frame demuxing and `stdout`/`stderr` filtering in `/containers/{id}/logs` (static and `follow=1`).
    - Fixed Docker API detached `/exec/{id}/start` to track real `Running` state and `ExitCode` in a background task while returning `200 OK` immediately, and switched headless exec pipes to blocking write ends (non-blocking read ends only) so >64 KiB exec output never fails with `EAGAIN`.
    - Restored `SIGPIPE` to `SIG_DFL` before exec across warm mother, `execution-rs`, `engine/native.rs`, and `phantom-build` so shell pipelines (`yes | head`) terminate cleanly.
    - Updated `phantom services status` to display `running` for live detached services and `phantom services down` to log per-service reverse-order teardown.
  - Verified end-to-end on Void Linux (`c0869dc8`): **151/151 PASS** (`FAIL=0, WARN=0`).

### Added
- **OCI image archives, multi-stage builds, rootless multi-UID mapping, and stack IPAM/DNS** (2026-12-26):
  - Added `phantom save <image> -o <file.tar[.gz]>` and `phantom load -i <file.tar[.gz]> [-t <tag>]` backed by `image_puller::oci_archive` (standard OCI Image Layout archives with SHA256 digest verification, atomic writes, and symlink/traversal rejection).
  - Enabled multi-stage `FROM <image> AS <stage>` and `COPY --from=<stage>` builds in `phantom-build`.
  - Added automatic rootless multi-UID `subuid`/`subgid` mapping via `newuidmap`/`newgidmap` with single-UID fallback when subid ranges or helper binaries are unavailable.
  - Added stack IPAM (`10.89.0.0/24`) and embedded zero-dependency UDP DNS (`*.phantom.local`) in `phantom services up --foreground`.
- **OCI runtime parity, service ports, init-agnostic supervision, and image pruning** (`0c0b215`, 2026-12-26):
  - Persisted full OCI image runtime config (`Entrypoint`, `Cmd`, `Env`, `WorkingDir`, `User`, `ExposedPorts`) to `phantom-config.json` on `phantom pull`, and added `-e/--env`, `--env-file`, `-w/--workdir`, `-u/--user`, and `--entrypoint` to `phantom run` (`--workdir`, `--user`, and `--entrypoint` fail closed with `--warm`; reserved wire-carrier keys stripped).
  - Added `-e/--env`, `--env-file`, and `-p/--publish` to `phantom session create` (alongside `-P/--profile`), wired through the daemon-side `PHANTOM_PORTS` carrier.
  - Enabled `[services.*]` `ports = [...]` in `phantom services` (requires `network = true`) with stack-wide cross-service host port collision validation (including `0.0.0.0` vs `127.0.0.1` wildcard checks).
  - Added init-agnostic supervision (`supervision.rs`, `#![deny(unsafe_code)]`) with `phantom services up --foreground`, `--supervised`, `--ready-fd <FD>` (must be `>= 3`), and `--stop-timeout <SECS>` (default `10`), `phantom services status --check`, `phantom services logs [service] [-n/--tail] [--follow] [-t/--timestamps]`, `PHANTOM_STATE_DIR`/`PHANTOM_RUNTIME_DIR` overrides, and best-effort `NOTIFY_SOCKET` (`READY=1`/`STOPPING=1`) without `libsystemd`.
  - Added symlink-safe `phantom images --remove <IMAGE>`, `phantom images --prune`, top-level `phantom rmi <IMAGE>`, and UTC ISO-8601 timestamps on `volume inspect`.
- **Rootless-safe `--cap-add` and `cap_add = [...]`** (2026-12-25):
  - Added safe-Rust capability parser/validator in `capabilities-rs` (`cap_spec.rs`, `#![deny(unsafe_code)]`) normalizing case and optional `CAP_` prefix, rejecting `ALL`, unknown names, empty strings, NUL bytes, and host-dangerous capabilities (`CAP_SYS_ADMIN`, `CAP_SYS_MODULE`, `CAP_SYS_RAWIO`, `CAP_SYS_BOOT`, `CAP_SYS_TIME`, `CAP_BPF`, `CAP_PERFMON`, `CAP_MAC_ADMIN`, `CAP_MAC_OVERRIDE`, `CAP_SYSLOG`) while preserving `PR_SET_NO_NEW_PRIVS`, Seccomp, and Landlock.
  - Added `phantom_drop_caps_except` in `kernel-rs` (`kernel.zig` + safe Rust wrapper) to retain only requested capabilities across bounding/effective/permitted/inheritable/ambient sets (best-effort ambient raise) while dropping all others.
  - Wired repeatable `--cap-add <CAP>` into cold `phantom run` (fails closed with `--warm`), warm `phantom session create` via `PHANTOM_CAP_ADD` wire carrier (re-validated in `daemon/warm/handlers.rs`, applied in `daemon/warm/mother.rs`, persisted across restarts, and stripped before child and sibling exec), `[services.*]` `cap_add = [...]` in `phantom.toml`, and Docker Compose `cap_add` migration in `phantom-migrate` (normalizes/dedupes allowed caps and warns/skips disallowed entries).
- **Session & service volumes, `--device`, and `--gpus` (CDI + `/dev/dri`)** (2026-12-25):
  - Added `-v/--volume` to `phantom session create` and lifted the volume block in `phantom services up` via `PHANTOM_VOLUMES` wire carrier (stripped before exec), `MotherSetup` bind mounts before `chroot` + Landlock, and volume persistence across automatic session respawns.
  - Added safe-Rust `--device <host>[:<container>][:<rwm>]` passthrough (`device_spec.rs`, `#![deny(unsafe_code)]`) for cold `phantom run` (verifies `/dev/` char/block nodes, symlink-safe target creation, fails closed with `--warm`).
  - Added safe-Rust `--gpus <all|device=...|vendor/class=name>` passthrough (`cdi.rs`, `#![deny(unsafe_code)]`) parsing standard CDI JSON specs (`/etc/cdi`, `/var/run/cdi`) with `/dev/dri` fallback for `all` (fails closed with `--warm`).
- **Standalone `phantom pull` command** (2026-12-25): added `phantom pull <image> [--verify] [-f/--force]`
  as a direct CLI wrapper around `image-puller` to pre-fetch or refresh cached rootfs images
  without starting a fragment.
- **TOML-native `phantom services` & `phantom migrate compose`** (2026-12-25):
  - Added `phantom services up|down|status|validate` (`commands/services.rs`) launching
    `[services.*]` in `depends_on` topological order as project-scoped detached sessions
    with rollback on failure and reverse-order teardown on `down`.
  - Added `PHANTOM_HEALTHCHECK` wire carrier (stripped before child exec) and
    `session::create_with_options` so sessions receive per-service `env` maps and
    sandboxed `HealthcheckConfig` probes.
  - Added `phantom migrate compose <docker-compose.yml> -o phantom.toml` in
    `phantom-migrate` (`--features migrate`) to convert Docker Compose YAML into
    `[services.*]` TOML with explicit warnings for unsupported keys.
- **Single-use warm mothers & `MotherPool`** (`7f9af74f`, 2026-12-25): replaced shared
  `layers/pool-<image>` warm mother reuse with O(1) exclusive checkout, per-run isolated
  `layers/warm-<image>-<daemon>-<seq>` overlays and `phantom_warm_mother_<daemon>_<seq>`
  cgroups, async background replenishment with failure backoff, and transparent
  `POOL_BUSY_MARKER` cold fallback without purging healthy daemons.
- **Session auto-restart supervision & `--restart` CLI flag** (`7f9af74f`, `f5acbace`, 2026-12-25):
  added `phantom session create --restart <no|on-failure|always>` (default `no`),
  `PHANTOM_RESTART_POLICY` wire carrier (stripped before child exec), bounded exponential
  backoff (`1s–30s`, 5-attempt cap, 60s healthy uptime reset), `stop_requested` suppression
  on explicit `phantom session kill` or daemon shutdown, and a `RESTART` column in
  `phantom session list`.
- **Standalone Zig eBPF-LSM helper** (`871b60a`, 2026-12-25): Added zero-`libbpf`/zero-`vmlinux.h`
  Zig `0.17.1` + freestanding C helper in `src/security/bpf-lsm/bpf-lsm-zig/`
  (`phantom-bpf-helper` + `phantom_lsm.bpf.o`).
- **Named sandboxed sessions** (`phantom session create|list|attach|pause|unpause|kill|checkpoint|restore|compact`):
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
    delegation is available.
  - Rootless zero-CRIU checkpoint/restore (`phantom session checkpoint|restore|compact`,
    `src/core/checkpoint-rs`): process tree, memory, FDs (incl. `TCP_REPAIR`) and the session
    upper layer to `~/.phantom/checkpoints/<name>/`, with incremental deltas (`--parent`),
    `--tree` support, and sandbox re-confinement on restore. Linux x86_64, kernel 5.6+;
    bundles are trusted input; restore latency unmeasured on this host.
- **Volumes, port publishing, healthchecks**: `-v/--volume src:dst[:ro|:rw]` bind mounts
  and named volumes (not supported with `--warm`), `-p/--publish
  host_port:guest_port[/tcp|/udp]` forwarding, healthcheck + restart policies
  (`no`/`on-failure`/`always` with backoff via `phantom session create --restart` and
  profile/`[services.*]` config) enforced in the session loop, and `[services.*]`
  validation + `depends_on` ordering (no services up/down command yet).
- **Per-fragment isolated storage** (three tiers; see `docs/architecture/components/warm-exec-v2.md`):
  - Ephemeral cold-run tier: normal cold runs use a per-run upper (`layers/run-<ts>`,
    `LayerKind::Tmpfs`), capped by the new `--upper-size` flag (default `512` MiB,
    `DEFAULT_UPPER_SIZE_MB`); `/tmp`, `/run` and `/var/tmp` are per-fragment tmpfs mounts;
    the layer is removed when the command exits.
  - Persistent session tier: sessions use an on-disk layer (`layers/session-<name>`,
    `LayerKind::Disk`), visible on the host at `~/.phantom/layers/session-<name>/upper`
    while the session is alive; removed on `session kill`, on natural exit, on startup
    reconcile and on `WarmDaemon::Drop`.
  - Read-only profile tier: profiles with `file_write = false` bind the image read-only
    into the merged view, sealed with `mount_setattr(2)` (classic `MS_REMOUNT` fallback
    before kernel 5.12).
  - Fail closed: when the overlay cannot be mounted the fragment fails; there is no
    silent fallback to shared-rootfs behavior, and the image is never modified by runs
    or sessions (verified: writes land in the upper, not the rootfs).
  - Measured on this host (release build, `alpine` cached): cold start ~5.9 ms median
    (40 samples), warm start ~6.1 ms, overlay mount + umount ~0.12 ms (100 iters);
    `--upper-size 1` verified to cap the run upper (`dd` stops at ~1 MB).

### Changed / Removed
- **Retired `--zygote` CLI flag** (`7f9af74f`, 2026-12-25): removed `--zygote` from
  `phantom run` and `phantom warm create` and dropped the direct `zygote-rs` dependency
  from `phantom-cli` (`src/core/zygote-rs` remains in the workspace for `execution-rs`).
- **Short-flag disambiguation** (`f1ee7367`, 2026-12-25): resolved `-p` collision on
  `phantom run` (`-p` = `--publish`, `-P` = `--profile`) and added `cli_debug_assert` test.

### Fixed
- **12 Medium audit findings** (`871b60a`, 2026-12-25):
  - `daemon/warm/handlers.rs`: added RAII `BorrowedFdsGuard` on `handle_exec` parse errors
    and 5 s write timeout on session `mother_writer`.
  - `daemon/warm/relay_loop.rs`: re-verify daemon running state and exact `mother_pid` under
    lock (`should_signal_mother_pid`) before healthcheck `SIGTERM`.
  - `network-rs/src/port_forward.rs`: capped TCP proxy tasks via `Semaphore`
    (`MAX_TCP_CONNS = 1024`), bounded UDP peers (`MAX_UDP_PEERS = 1024`), and added 50 ms
    backoff on accept/recv errors.
  - `volume_spec.rs`: canonicalized named volumes inside `volumes_dir` and opened sources
    with `O_DIRECTORY|O_NOFOLLOW`.
  - `checkpoint-rs`: rejected truncated 64 KiB xstate buffers and excluded
    `-ENOIOCTLCMD` (`-515`) from `ERESTART*`.
  - `cgroups-rs` & `engine/native.rs`: added `ensure_valid()?` to limit setters, returned
    `Option` from `delegated_cgroup_base()`, and added `cgroup.kill` retry + warning in
    `CgroupGuard::drop`.
  - `user_resolve.rs` & `commands/run.rs`: expanded `+UID` tests, hid deprecated `--engine`
    no-op, and failed loudly on `--wasm` with an image name.
- **`checkpoint-rs` on glibc 2.41+** (`e0ac4db`, 2026-12-24): Captured exact worker
  `clear_child_tid` via remote `prctl(PR_GET_TID_ADDRESS)` into a temporary post-VMA
  scratch page (falling back to TLS scan only if unavailable), preventing `pthread_join`
  hangs on restore (e.g., Ubuntu 24.04+ CI).
- **Stamp-validated rootfs cache**: extracted rootfs trees now carry a
  `.phantom-stamp` (image ref, manifest digest, layer digests) written into the
  temp extraction dir before the atomic rename publishes the cache entry. A
  present-but-invalid stamp (corrupt, wrong image, no layers) discards the cached
  tree and re-pulls instead of silently trusting it; a missing stamp (pre-stamp
  cache or manually extracted rootfs) is still accepted. Stale `temp-*`
  extraction dirs from interrupted pulls are removed instead of extracted over.
  Validation is one local file read, so cached cold runs stay network-free.
- **Placeholder SHA256 constants for downloaded helpers**: `image-puller`'s
  fuse-overlayfs and proot downloaders carried fabricated-looking hardcoded hashes, so
  verification always failed and the `--overlay`/`--proot` paths could never run.
  Replaced with the real SHA256 of the upstream binaries (fuse-overlayfs v1.13:
  `0011ad82…a4a`; proot static: `8007ba1a…987`, both verified by download + execution).
  The `--overlay` fuse path now works (~23.8 ms median cold vs ~10 ms native kernel
  overlay). The upstream static proot binary itself segfaults on this host's kernel even
  for host `/bin/true` — a separate upstream incompatibility, not a checksum issue.
- **Re-measured performance after the 35-commit refactor pull** (2026-12-23, release,
  `alpine` cached): cold `run alpine true` ~9–11 ms median (40×3; was 5.9 ms pre-refactor),
  warm ~7.1 ms (pool 1, n=30), `--version` ~2.7–4.3 ms, overlay mount+umount 0.17 ms
  (tmpfs upper) / 0.11 ms (disk upper), 100 MB write to tmpfs upper ~1 GB/s.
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
  for image runs; ~5.9 ms measured on this host (release, 40 samples).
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
- **License switched to `GPL-2.0-or-later`** (`24ad379`, 2026-12-25): Replaced MIT `LICENSE`
  with GNU GPL v2 text and declared `GPL-2.0-or-later` across the workspace and all crate
  manifests (plus README/AGENTS and BPF SPDX headers).
- **`phantom-build` native namespace sandbox** (`7641d77`, 2026-12-25): Replaced external
  `bwrap` `RUN` execution with native Linux namespaces in
  `src/tools/phantom-build/src/sandbox.rs` (user/mount/PID/IPC/UTS namespaces, uid/gid
  maps, fresh `/dev`/`/tmp`/`/proc`, chroot with rootfs `PATH` resolution, `pdeathsig`).
  Removed unused `phantom-build` binary and duplicate CLI `BuildArgs`.
- **Binary slimming & optional feature gating** (`871b60a`, 2026-12-25): Stripped release
  binary shrunk `7.62 MiB → 5.91 MiB` (`--version 1.14 ms → 0.82 ms`):
  - Removed `bpf-lsm-rs`/`aya` from `phantom-cli` and default features of `security-rs`
    and `execution-rs` (`aya` remains optional behind `security-rs`'s `bpf-lsm` feature).
  - Gated `phantom-debug`, `phantom-migrate`, and `security-scanner` behind optional Cargo
    features (`default = []`, `full = ["debug", "migrate", "scanner"]`).
  - Eliminated `regex` workspace-wide (`env_logger` `default-features = false`, std string
    parsers in `security-scanner` and `phantom-debug`, dropped unused dep in `phantom-migrate`).
- **`rustls` & `opt-level = "z"` release profile** (`86c54f0`, 2026-12-24): Switched
  workspace `reqwest` from OpenSSL (`native-tls`) to `rustls` (dropping runtime
  `libssl.so.3`/`libcrypto.so.3` load; `--version 2.16 ms → 1.14 ms`) and set
  `[profile.release] opt-level = "z"` with per-crate `opt-level = 3` overrides for
  `flate2`, `sha2`, and `checkpoint-rs` (stripped binary `8.63 MiB → 7.62 MiB`).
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
  `attach` (rung 1), idle/manual `pause` (rung 1.5), and rootless zero-CRIU checkpoint/restore
  (rung 2; restore latency unmeasured).
  `--zygote` is described as what it is, a pre-fork spawn accelerator with a historical
  name: not frozen-state activation, not resume, and not a sandbox (no user/PID/net
  namespace, no seccomp, no Landlock, no capability drop; skipped when a policy is set).
- **Cold start**: `ImagePuller::with_config` built a registry client (TLS roots) and an
  image store on every run, ~23 ms, even for an already-extracted rootfs. Both are now
  built inside `pull()`; cold fell from 39 ms.
- **Warm pools are shared sandboxes**: commands in a pool write through the pool's
  shared upper layer (`layers/pool-<image>`); the image itself is never modified.
  Sessions are the isolated exception (see Added).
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
