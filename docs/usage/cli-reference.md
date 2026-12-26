# CLI Reference

Status: verified against `f5acbace`. `phantom <command> --help` is authoritative — this page documents the full command surface, feature gating, and non-obvious behavior.

## Commands

| Command | Feature Gate | Purpose |
|---|---|---|
| `run` | default | execute a command in a fragment (image or host command) |
| `create` | default | register a fragment (bookkeeping only — see below) |
| `list` | default | list registered fragments |
| `logs` | default | read `~/.phantom/logs/<name>.log` |
| `destroy` | default | remove a fragment (module: `commands/delete.rs`) |
| `stop` | default | stop a running fragment |
| `restart` | default | restart a fragment |
| `inspect`, `status`, `monitor` | default | fragment detail, summary, live view |
| `update` | default | change a fragment's configuration |
| `health` | default | system health checks |
| `metrics` | default | `show` system metrics or `serve` Prometheus/JSON endpoint |
| `clean` | default | remove rootfs images and cached state |
| `pull` | default | pre-pull an OCI image into the local rootfs cache (`--verify`, `-f/--force`) |
| `images`, `search` (alias `s`) | default | local images; Docker Hub search |
| `build` | default | build an image from a Fragmentfile |
| `migrate` | `--features migrate` (or `full`) | import from Docker/Podman/disk images (`phantom-migrate`) |
| `network` | default | `list`, `up`, `add-ip`, `create-veth` |
| `volume` | default | `create`, `list`, `inspect`, `remove`, `prune` |
| `profile` | default | `list` and `show` profiles |
| `warm` | default | `create`, `list`, `remove`, `remove-all`, `benchmark`, `supervise`, `status` |
| `services` | default | TOML-native multi-service orchestration (`up`, `down`, `status`, `validate`) |
| `session` | default | named sandboxed fragment sessions (`create`, `list`, `attach`, `pause`, `unpause`, `kill`, `checkpoint`, `restore`, `compact`) |
| `security` | default (`audit`) / `--features scanner` (`scan`, `list-vulns`, `update-db`) | fragment security audit and optional vulnerability scanning |
| `registry` | default | registry credentials/endpoints |
| `debug` | `--features debug` (or `full`) | `attach`, `profile`, `info` |
| `benchmark` | default | run the performance suite |
| `explain` | default | print the security model (`--detailed` for extra info) |

## `phantom run`

```bash
phantom run [OPTIONS] IMAGE [COMMAND...]
phantom run [OPTIONS] COMMAND...          # no image: host fork-exec
```

| Flag | Short | Meaning |
|---|---|---|
| `--profile <name>` | `-P` | Security profile (`sandbox`, `hardened`, `wasm`, or custom from config). Defaults to `sandbox` for cold runs; warm path uses the pool's bound profile |
| `--network` | `-n` | Keep the host network namespace and `resolv.conf` |
| `--volume <spec>` | `-v` | Bind-mount a host path or named volume (`src:dst[:ro|:rw]`). Not supported with `--warm` |
| `--device <spec>` | | Pass through a host `/dev/` character or block device (`host[:container][:rwm]`). Fails closed with `--warm` |
| `--gpus <spec>` | | Expose host GPUs via CDI specs (`/etc/cdi`, `/var/run/cdi`) or `/dev/dri` fallback (`all`, `device=0`, or CDI ID like `nvidia.com/gpu=all`). Fails closed with `--warm` |
| `--cap-add <cap>` | | Retain a rootless-safe Linux capability (repeatable; e.g., `NET_BIND_SERVICE`). Rejects `ALL`, unknown names, and host-dangerous caps (`CAP_SYS_ADMIN`, `CAP_SYS_MODULE`, `CAP_SYS_RAWIO`, `CAP_SYS_BOOT`, `CAP_SYS_TIME`, `CAP_BPF`, `CAP_PERFMON`, `CAP_MAC_ADMIN`, `CAP_MAC_OVERRIDE`, `CAP_SYSLOG`). Preserves `NO_NEW_PRIVS`, Seccomp, and Landlock. Fails closed with `--warm` |
| `--publish <spec>` | `-p` | Publish a host port (`host_port:guest_port[/tcp|/udp]` or `host_ip:host_port:guest_port[/tcp|/udp]`) |
| `--root` | `-r` | Run as true root (requires sudo) |
| `--upper-size <mib>` | | Per-run writable layer cap for cold runs; default `512` (`DEFAULT_UPPER_SIZE_MB`). Must be > 0 |
| `--memory <mib>` | `-m` | Cgroup v2 memory limit in MiB (`0` disables the cap) |
| `--cpus <count>` | | Cgroup v2 CPU count limit (`0` disables the cap) |
| `--pids-limit <n>` | | Cgroup v2 max processes/threads (`0` disables the cap) |
| `--wasm` | | Run a `.wasm` module via Wasmtime (requires `--features wasm`) |
| `--warm` | | Use a warm pool (single-use replenished mother with per-run overlay isolation; PTY for interactive runs) |
| `--no-pull` | | Do not pull the image if it is missing (unused by `--warm`) |
| `--verify` | | Strict SHA256 verification of downloaded layers (unused by `--warm`) |
| `--config <path>` | | Alternate config file |


The hidden `--engine` flag is a deprecated no-op — the native Linux sandbox (namespaces, `pivot_root`/`chroot`, Seccomp, Landlock, capabilities, cgroups v2) is the only engine. There is no `bwrap`, `proot`, `fuse-overlayfs`, or external OCI `--runtime` path.

### Examples

```bash
phantom run alpine sh                        # native sandbox, default profile
phantom run --profile hardened alpine sh     # no writes, no network
phantom run -n alpine apk update             # host network enabled
phantom run --memory 256 --cpus 1 --pids-limit 64 alpine sh
phantom run --volume ./data:/data:rw --network --publish 8080:80/tcp alpine sh
phantom run --warm alpine true               # warm pool
phantom run --wasm app.wasm                  # WASM module (requires --features wasm)
phantom run sh -c 'uname -a'                 # no image: host fork-exec
```

## `phantom create`

`create` is **not** a container yet. It fork-execs `sleep 999999999` on the host with seccomp, Landlock, and capabilities applied to the child, but with no namespaces and no rootfs, then records that PID in `~/.phantom/registry.json`. Treat `create`/`list`/`destroy` as registry bookkeeping until full lifecycle support lands.

## `phantom session`

Named sandboxed fragment sessions keep running after the client disconnects and can be reattached or paused on demand. Sessions run inside a dedicated warm mother fragment with a daemon-owned PTY and a 64 KiB bounded ring buffer scrollback.

```bash
phantom session create <image> [cmd...] --name <name> [-p profile] [--freeze-after <secs>] [--detach] [--restart <no|on-failure|always>] [-v/--volume <src:dst[:ro|:rw]>] [--cap-add <cap>]
phantom session list
phantom session attach <name>
phantom session pause <name>
phantom session unpause <name>
phantom session kill <name>
phantom session checkpoint <name> [--leave-running] [--parent <bundle>] [--tree]
phantom session restore <name> [--user-pid-ns] [--preserve-pid <pid>] [--tree]
phantom session compact <name>
```

| Subcommand | Purpose |
|---|---|
| `create` | Start a named session inside a warm pool slot. `--detach` runs in the background; `--freeze-after <secs>` sets idle auto-freeze duration (requires writable cgroup v2 freezer); `--restart <no\|on-failure\|always>` enables auto-restart supervision (default `no`; 1s–30s backoff, 5-attempt cap, 60s healthy reset); `-v`/`--volume` mounts host paths or named volumes (persisted across restarts); `--cap-add <cap>` retains allowlisted rootless-safe Linux capabilities (persisted across restarts) |
| `list` | List active sessions (`running`, `detached`, `frozen`), command PID, daemon PID, and `RESTART` policy/count (`no`, `on-failure (N)`, `always (N)`); reaps dead records |
| `attach` | Connect to an active session, replaying up to 64 KiB of recent PTY output before streaming live stdio |
| `pause` | Freeze a detached session's cgroup (`cgroup.freeze = 1`). Refused if attached; idempotent if already paused |
| `unpause` | Thaw a frozen session's cgroup (`cgroup.freeze = 0`). Idempotent if already thawed |
| `kill` | Suppress auto-restart, terminate the session command, release the pool slot, and delete the session record |
| `checkpoint` | Dump process state (tree, memory, FDs, session upper layer) to `~/.phantom/checkpoints/<name>/` — rootless, zero-CRIU. `--leave-running` keeps the original alive; `--parent <bundle>` writes an incremental delta; `--tree` checkpoints the descendant fork tree |
| `restore` | Restore a checkpointed session into a re-confined sandbox. `--user-pid-ns`/`--preserve-pid` restore into a fresh rootless PID namespace; `--tree` restores a `--tree` bundle |
| `compact` | Compact an incremental checkpoint delta chain into a standalone bundle |

Each session writes through its own on-disk layer at `~/.phantom/layers/session-<name>/upper`, removed on `session kill` or when the command exits. Checkpoint bundles are trusted input (Linux x86_64, kernel 5.6+ `pidfd_getfd`). See [`docs/architecture/components/checkpoint-restore-v1.md`](../architecture/components/checkpoint-restore-v1.md).

## `phantom warm`

```bash
phantom warm create <image> [size] [-p profile] [--supervise <bool>] [--max-sessions <n>]
phantom warm list
phantom warm remove <image>
phantom warm remove-all
phantom warm benchmark [--iterations <n>] [--size <n>]
phantom warm supervise <image>
phantom warm status <image>
```

`-p` / `--profile` binds the profile at pool creation. A later `phantom run --warm --profile <other>` is a hard error. `--max-sessions` (default `16`) bounds concurrent sessions per daemon. Warm pool runs use isolated per-run `layers/warm-<image>-<daemon>-<seq>` layers (torn down after each run); sessions use isolated `layers/session-<name>` layers.

## Feature-Gated Commands

Rebuild with `--features full` (or the individual feature) to enable:

- **`--features migrate`**: `phantom migrate compose|docker|podman|analyze ...`
- **`--features debug`**: `phantom debug attach|profile|info`
- **`--features scanner`**: `phantom security scan|list-vulns|update-db` (`phantom security audit` is always compiled in)
- **`--features wasm`**: `phantom run --wasm <file.wasm>`

## Exit Codes

`run` propagates the command's exit status. A failure inside sandbox setup reports `127` (the command was never executed). Signals are forwarded, so a `SIGTERM` to the CLI exits `143`.

## Environment

- `PHANTOM_PROFILE` — carries the requested profile to the warm daemon (stripped before exec).
- `PHANTOM_RESTART_POLICY` — carries the requested session restart policy (`no`, `on-failure`, `always`) to the warm daemon (stripped before exec).
- `PHANTOM_HEALTHCHECK` — carries a JSON-serialized `HealthcheckConfig` to the warm daemon for session healthcheck supervision (stripped before exec).
- `PHANTOM_VOLUMES` — carries JSON-serialized `VolumeMount` specs to the warm daemon for session and service bind mounts (stripped before exec).
- `PHANTOM_CAP_ADD` — carries JSON-serialized canonical capability names to the warm daemon for session and service `--cap-add` / `cap_add` (re-validated by daemon and stripped before child and sibling exec).
- `PHANTOM_CONFIG` — overrides default config file discovery.
- `PHANTOM_LOG_JSON` — set to `1` or `true` for JSON-formatted log lines.
- `HOME` — preserved across `sudo -E` re-exec when elevated privileges are requested.
