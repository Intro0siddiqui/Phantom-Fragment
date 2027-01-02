# Warm Exec v2 — Architecture & Protocol

> **Status: implemented.** This document describes the current warm daemon, session, and
> storage architecture as implemented in `src/cli/phantom-cli/src/daemon/warm/`
> (verified at commit `c0869dc8`, 2027-01-02). Earlier pre-Phase-1 defect prose and superseded
> roadmaps have been condensed into the historical defect table at the end.
>
> **Unified supervisor & pure-`epoll` reactor (`c0869dc8`):** Per-image `--internal-warm-daemon`
> processes, `DaemonSupervisor`, and on-disk `FragmentPool` shims have been retired. A single
> on-demand `--internal-supervisor` process (listening on `supervisor.sock`, auto-exiting when
> idle) manages all multi-image warm pools (`PoolEnsure`/`PoolRemove`/`PoolList`) and active
> sessions (`FragmentStore` in `~/.phantom/fragments/`). Its runtime is a single-threaded Linux
> `epoll` + `timerfd` + `eventfd` reactor (`daemon/warm/reactor.rs`) backed by a bounded 4-thread
> `WorkerPool` (~5 flat OS threads regardless of session count), supporting both PTY sessions and
> separate stdout/stderr pipes for non-TTY (`tty = false`) Docker API containers.

## What warm is

Warm is an **execution mode**, not a security level and not a second program. It runs
the same fragment as cold; the only thing it changes is *where the latency is paid*.

Cold pays, per command: create namespaces, build the root, mount `/proc`, `/tmp`, and
`/dev`, apply the security stack, `exec`. Warm pays that once at pool fill and then
serves each command from a live, pre-sandboxed **mother fragment**.

The small host process that accepts Unix sockets is only the listener; it does not run
the command and is not a warm method of its own.

### Warm methods

| Method | What is kept | What a start does | Status |
|---|---|---|---|
| **Mother fragment (complete)** | A live, pre-sandboxed process with namespaces, chroot, procfs, Landlock, caps, seccomp, optional cgroup, and the image rootfs | `fork` + `exec` over a daemon↔mother `socketpair` | Implemented (`--warm`) |
| **Semi mother** | Isolation and security state only, without the image | Apply image dynamically per request | Not implemented |
| **Artifact / cache** | On-disk pulled layers, extracted rootfs (`.phantom-stamp`-validated), build cache | Full cold path with less I/O work | Partial (images/rootfs only) |

### Not a warm method: fragment save / resume (sessions)

Keeping a fragment alive between commands is a **persistence** feature, not a start
tier. Three rungs, increasing cost and capability:

1. **Live + attach** (rung 1) — the fragment stays running after client disconnect;
   `phantom session attach` reconnects, replays the 64 KiB PTY ring buffer scrollback,
   and proxies the PTY. Per-session mother parallelism is bounded by `--max-sessions`
   (default `16`, set at `warm create`). Dies with the host daemon.
2. **Pause / Freeze** (rung 1.5) — `phantom session pause|unpause <name>` or
   `--freeze-after <secs>` writes `1`/`0` to cgroups v2 `cgroup.freeze` and reads it
   back to confirm before updating state. Pausing an attached session is rejected;
   pausing an already-frozen session or unpausing a detached session is a no-op.
   Requires delegated cgroup v2 permissions.
3. **Checkpoint** (rung 2) — rootless zero-CRIU dump/restore via
   `src/core/checkpoint-rs` (`phantom session checkpoint|restore|compact`) to
   `~/.phantom/checkpoints/<name>/`. Saves process tree, memory, FDs (pipes, memfd,
   TTY, `AF_UNIX`, `TCP_REPAIR`), and the session upper layer. Survives reboot and
   re-applies sandbox confinement on restore. Linux x86_64, kernel 5.6+; bundles are
   trusted input. See [`checkpoint-restore-v1.md`](./checkpoint-restore-v1.md).

`--zygote` has been **retired** from `phantom run` and `phantom warm create` (and the
direct `zygote-rs` dependency dropped from `phantom-cli`). `src/core/zygote-rs` remains
in the workspace only for `execution-rs`; it is a pre-fork spawn accelerator
(`CLONE_NEWNS` + bind-mounted rootfs + `pivot_root` only, with no security stack) and
is never resume or a sandbox.

## Session state machine

```text
create ──► Running ──detach──► Detached ──idle/pause──► Frozen
             ▲                    ▲                        │
             └──── attach ────────┴────── unpause ─────────┘
any ── command exits (policy=no or stop_requested or cap hit) ──► Dead (reaped)
any ── command exits (on-failure / always, backoff 1s..30s)   ──► Respawned
attached ── pause refused ("cannot pause attached session: detach first")
```

## Storage tiers

Every fragment writes through its own overlay upper; the image rootfs is never modified:

1. **Read-only profile tier** (`file_write = false`): image bind-mounted read-only,
   sealed with `mount_setattr(2)` (`MS_REMOUNT` fallback before kernel 5.12).
2. **Ephemeral cold-run tier**: per-run `layers/run-<ts>` (`LayerKind::Tmpfs`), capped
   by `--upper-size` (default `512` MiB), removed on exit. `/tmp`, `/run`, and
   `/var/tmp` are per-fragment tmpfs mounts.
3. **Persistent session tier**: per-session on-disk `layers/session-<name>`
   (`LayerKind::Disk`), visible at `~/.phantom/layers/session-<name>/upper` while alive,
   removed on `session kill`, natural exit, startup reconcile, and `WarmDaemon::Drop`.
4. **Single-use warm pool tier**: each pre-sandboxed mother in `MotherPool` gets its
   own isolated per-run overlay `layers/warm-<image>-<daemon>-<seq>` and cgroup
   `phantom_warm_mother_<daemon>_<seq>`. A mother serves exactly one `phantom run --warm`
   request, then exits and tears down its layer while an async replenisher spawns a
   fresh replacement (with exponential backoff on failure). If all slots are busy or
   replenishing, the daemon returns `POOL_BUSY_MARKER` and the client transparently
   falls back to a cold start without purging healthy daemons.

**Fail closed.** If the overlay cannot be mounted, the fragment fails instead of
falling back to a shared rootfs.

## Module layout

```text
src/cli/phantom-cli/src/daemon/warm/
├── mod.rs         # Public re-exports, imports, unit tests
├── protocol.rs    # #![deny(unsafe_code)] Wire format, framing, SCM_RIGHTS FD passing
├── state.rs       # DaemonState, MotherPool (O(1) checkout + async replenish), SessionEntry, ring buffer
├── handlers.rs    # Client dispatch, BorrowedFdsGuard, SessionExec forwarding
├── mother.rs      # Pre-sandboxed mother loop, fork/exec, sibling SessionExec, reaping
├── relay_loop.rs  # mother_waiter_loop, sandboxed session_healthcheck_loop
└── client.rs      # Client RPC helpers, PTY proxying, signal forwarding
```

Related files:
- `src/cli/phantom-cli/src/commands/warm.rs` — `warm create|list|remove|benchmark`
- `src/cli/phantom-cli/src/commands/run.rs` — `run` dispatch (cold, `--warm`)
- `src/cli/phantom-cli/src/engine/sandbox.rs` — shared Landlock/caps/seccomp stack
- `src/core/network-rs/src/port_forward.rs` — TCP/UDP port publishing relay

## Wire protocol (`protocol.rs`)

Binary header (`HEADER_SIZE = 10` bytes, little-endian):

```text
[magic:4][version:1][type:1][length:4][payload:length]
```

- `PROTOCOL_MAGIC`: `0x50484E54` (`"PHNT"`)
- `PROTOCOL_VERSION`: `2`
- `MAX_MESSAGE_SIZE`: `1 MiB` (`1024 * 1024`), validated before payload allocation
- `PROFILE_ENV`: `"PHANTOM_PROFILE"` (reserved env carrier stripped before child exec)
- `RESTART_POLICY_ENV`: `"PHANTOM_RESTART_POLICY"` (reserved env carrier for session `--restart`, stripped before child exec)
- `PROFILE_MISMATCH_MARKER`: `"warm profile mismatch:"` (fatal on client; no cold fallback)
- `POOL_BUSY_MARKER`: signals the client to fall back cleanly to a cold run when all mother slots are replenishing

| Code | `MessageType` | Direction / Role |
|---|---|---|
| `0x01` | `Exec` | c→d: run command (with optional `SCM_RIGHTS` stdio FDs) |
| `0x02` | `ExecResponse` | d→c: exit code, PID, optional error |
| `0x03` | `Shutdown` | c→d: stop daemon |
| `0x04` | `HealthCheck` | c→d: probe daemon |
| `0x05` | `HealthResponse` | d→c: `HealthStatus` payload |
| `0x06` | `GetMetrics` | c→d: fetch counters/Prometheus text |
| `0x07` | `MetricsResponse` | d→c: `MetricsResponse` payload |
| `0x08` | `Signal` | c→d: 1-byte signal number relayed to running command |
| `0x09` | `Attach` | c→d: attach to named session (PTY stream via `SCM_RIGHTS`) |
| `0x0A` | `Detach` | c→d: detach without killing session |
| `0x0B` | `SessionList` | c→d: list active sessions |
| `0x0C` | `SessionListResponse` | d→c: active session metadata |
| `0x0D` | `Resize` | c→d: PTY `TIOCSWINSZ` rows/cols |
| `0x0E` | `Freeze` | c→d: pause session via `cgroup.freeze` |
| `0x0F` | `Unfreeze` | c→d: resume session via `cgroup.freeze` |
| `0x10` | `SessionExec` | c→d / d→m: execute sibling command inside an active session's mother |
| `0xFF` | `Error` | d→c: error message |

## Key runtime guarantees

### FD handoff & lifecycle (`handlers.rs`)

- **Why FD handoff**: the daemon stays off the data path for non-TTY runs; kernel
  backpressure, `isatty(1)`, and pipeline EOF behave identically to local commands.
  For interactive TTY runs, the client allocates a PTY (`openpty`), puts the host
  terminal in raw mode, passes the slave as 0/1/2, and proxies the master (merged
  stdout/stderr, as in `docker run -t`).
- **`BorrowedFdsGuard`**: RAII guard inside `handle_exec` ensures borrowed `SCM_RIGHTS`
  FDs are closed on `parse_exec_request` errors or any early exit path, preventing FD
  leaks in the daemon.
- **`mother_writer` timeout**: each session's cloned `mother_writer: Arc<Mutex<UnixStream>>`
  sets a **5-second** `set_write_timeout` so a stalled mother cannot wedge daemon threads.

### Sibling execution inside a session (`mother.rs`, `handlers.rs`)

- `handle_session_sibling_exec` forwards `MessageType::SessionExec` to the target
  session's `mother_writer` with a trailing 8-byte little-endian `req_id` and waits up
  to 60 s on an `mpsc::sync_channel`.
- In `mother.rs`, `spawn_session_sibling` forks inside the mother's existing namespaces,
  rootfs, and writable layer. On parse failure, it salvages the trailing 8-byte `req_id`
  when present and never emits `req_id = None` (which `mother_waiter_loop` reserves for
  primary session exit).
- `reap_siblings` non-blockingly reaps exited sibling children via `waitpid(..., WNOHANG)`
  and returns `req_id`-tagged `ExecResponse` frames.

### Sandboxed healthchecks (`relay_loop.rs`)

- `session_healthcheck_loop` checks host PID liveness (when `command_pid_is_host` is
  true) and dispatches the configured probe command **inside the session's sandboxed
  mother** via `run_sandboxed_session_probe` (`MessageType::SessionExec`), never on the
  host.
- Frozen sessions are skipped while paused.
- After `retries` consecutive failures, the loop re-acquires `active_sessions` and
  checks `should_signal_mother_pid(daemon_running, current_mother_pid, expected_mother_pid)`
  before sending `SIGTERM`, preventing stale signals if the daemon is shutting down or
  the session entry was removed or replaced.

### Session auto-restart supervision (`relay_loop.rs`, `healthcheck.rs`)

- `phantom session create --restart <no|on-failure|always>` (default `no`) sends
  `PHANTOM_RESTART_POLICY` on `ExecRequest.env` when non-default. `handle_session_exec`
  parses it into `SessionMeta.restart_policy` / `ActiveSession.restart_policy` and
  strips it (alongside `PHANTOM_PROFILE`) before child execution.
- On primary process exit, `mother_waiter_loop` checks `RestartPolicy::should_restart`.
  Respawns use bounded exponential backoff (`1s, 2s, 4s, 8s, 16s, 30s`;
  `RESTART_BACKOFF_CAP_SECS = 30`), a 5-attempt cap (`MAX_RESTART_ATTEMPTS = 5`), and
  reset the counter after 60 s of healthy uptime (`HEALTHY_RESET_SECS = 60`).
- Respawned instances reuse the session's on-disk layer (`layers/session-<name>`) and
  preserve the 64 KiB PTY ring buffer.
- Explicit `phantom session kill` or daemon shutdown (`SIGTERM`/`SIGKILL`) sets
  `stop_requested = true` both in memory and in `SessionMeta` on disk to suppress
  respawn.

### Port forwarding caps (`port_forward.rs`)

- TCP relay limits concurrent proxy tasks via a `tokio::sync::Semaphore` with
  `MAX_TCP_CONNS = 1024` (with 50 ms backoff on accept/recv errors).
- UDP relay bounds tracked client peers to `MAX_UDP_PEERS = 1024` with
  `DEFAULT_UDP_IDLE_TTL = 60s` and `evict_udp_peers_if_full` on insertion.

## Known limitations

| Limitation | Impact |
|---|---|
| Mother concurrency bounded by `--max-sessions` | Requests above the daemon limit (default 16) are rejected |
| Pause needs delegated cgroup v2 | `phantom session pause` and `--freeze-after` require writable `cgroup.freeze` |
| PTY output is merged | Interactive stdout and stderr share one stream |
| No semi mother | Every pool builds a complete mother for its image |
| Live/frozen sessions are ephemeral | Only an explicit `session checkpoint` bundle survives daemon death or reboot |
| No artifact cache beyond images | Repeated cold runs redo non-image work |

## Measurements

Host benchmarks from 2026-12-23 (release build, `alpine` cached, command `true`):

| Path | Result |
|---|---|
| `phantom --version` (n=40) | 2.7–4.3 ms median (later reduced to `1.14 ms` with `rustls` in `86c54f0` and `0.82 ms` after slimming in `871b60a`) |
| Cold `run alpine true` (n=40 ×3) | 9.2 / 9.8 / 10.8 ms median |
| Warm `run --warm alpine true`, pool of 1 (n=30 ×2) | 7.13 / 7.11 ms median |
| Cold `run --overlay alpine true` (fuse-overlayfs, n=20) | ~23.8 ms median |
| Overlay mount + umount (100 iters) | 0.17 ms tmpfs / 0.11 ms disk upper |
| Write 100 MB to tmpfs upper | ~92–107 ms (~1 GB/s) |
| Stripped release binary size | 8.63 MiB → 7.62 MiB (`86c54f0`, `opt-level = "z"` + `rustls`) → 5.91 MiB (`871b60a`, feature-gating + slimming) |

On 16 concurrent runs, a pool of 1 hit 33/21 ms wall vs 20/20 ms cold because extra slots
fell back to cold. Warm's primary value is moving setup latency to pool-creation time
for heavy images or policies.

## Historical defect ledger (D1–D16)

All critical Phase 1/2 defects identified in the original 2026-10-27 design record:

| ID | Summary | Resolution |
|---|---|---|
| D1 | Warm lacked `chroot` / user ns / security stack | Fixed (`9bfb691`, `da29af7`); pre-sandboxed mother |
| D2 | Warm stdout/stderr discarded | Fixed via `SCM_RIGHTS` FD handoff + client-owned PTY |
| D3–D5 | Single-request blocking daemon protocol | Replaced by Protocol v2, per-session mothers, concurrent `Arc<DaemonState>` |
| D6 | Daemon inherited launcher session (`Ctrl+C`) | Fixed: `setsid()`, ignore `SIGHUP`, clear `PR_SET_PDEATHSIG` |
| D7 | Hardcoded 10-byte health probe | Fixed (`1802f71`): uses real `Message` codec |
| D8 | Per-request `meta.json` `sync_all()` | Tracked for pool state refactor |
| D9 | Landlock applied without TSYNC | Fixed (`717b708`): `.all_threads(true)` |
| D10 | Non-numeric `user` passed to `bwrap` | Fixed (`8081893`); `phantom-build` later moved off `bwrap` (`7641d77`) |
| D11 | Trailing empty argv passed to `execvp` | Fixed (`925d88f`) |
| D12 | `warm remove` leaked daemon process | Fixed (`b8534ca`): kills daemons before removing pool dir |
| D13 | Leftover `Signal` frames broke next request | Fixed: single `SIGKILL` on client EOF; mother drops stray `Signal` |
| D14 | 5 s read timeout re-ran long commands | Fixed: client clears read timeout (`set_read_timeout(None)`) |
| D15 | Warm commands non-interactive | Fixed: client `openpty()` + raw mode + `setsid()`/`TIOCSCTTY` |
| D16 | Missing `/proc` and PID/IPC/UTS namespaces | Fixed: mother unshares `USER\|NS\|PID\|IPC\|UTS` and mounts `/proc` |

## Deferred work

- **Semi mother**: image-less pre-sandboxed mother with dynamic image bind per request.
- **Pool `meta.json` fsync removal** (D8): keep live pool state purely in daemon memory.
- **Shared-memory ring buffer**: only if RPC latency becomes dominant over CLI startup.
- **Landlock ABI 11 `NO_NEW_PRIVS` flag** and newer kernel flags (`CLONE_PIDFD_AUTOKILL`).
