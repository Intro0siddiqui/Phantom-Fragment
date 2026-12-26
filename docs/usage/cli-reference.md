# CLI Reference

Status: verified against `0c0b215`. `phantom <command> --help` is authoritative — this page documents the full command surface, feature gating, and non-obvious behavior.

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
| `images`, `rmi`, `search` (alias `s`) | default | list/stats/remove/prune cached local images; Docker Hub search |
| `save`, `load` | default | export (`-o <file.tar[.gz]>`) and import (`-i <file.tar[.gz]> [-t <tag>]`) OCI Image Layout tarballs |
| `build` | default | build an image from a Fragmentfile (supports multi-stage `FROM <image> AS <stage>` and `COPY --from=<stage>`) |
| `migrate` | `--features migrate` (or `full`) | import from Docker/Podman/disk images (`phantom-migrate`) |
| `network` | default | `list`, `up`, `add-ip`, `create-veth` |
| `volume` | default | `create`, `list`, `inspect`, `remove`, `prune` |
| `profile` | default | `list` and `show` profiles |
| `warm` | default | `create`, `list`, `remove`, `remove-all`, `benchmark`, `supervise`, `status` |
| `services` | default | TOML-native multi-service orchestration (`up`, `down`, `status`, `logs`, `validate`) |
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
| `--env <spec>` | `-e` | Set an environment variable inside the fragment (`KEY=VAL` or inherited `KEY`; repeatable). Reserved wire-carrier keys are stripped |
| `--env-file <path>` | | Read environment variables from a file (repeatable). Overridden by `-e/--env` |
| `--workdir <dir>` | `-w` | Working directory inside the fragment (overrides image `WorkingDir`; rejects NUL byte). Fails closed with `--warm` |
| `--user <spec>` | `-u` | User to run as inside the fragment (`user[:group]` or `uid[:gid]`; overrides image `User`, cleared by `-r/--root`). Fails closed with `--warm` |
| `--entrypoint <cmd>` | | Override the image `ENTRYPOINT` (empty string clears it). Fails closed with `--warm` |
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

**OCI `phantom-config.json` defaults & precedence:** Pulled and built images persist OCI config (`Entrypoint`, `Cmd`, `Env`, `WorkingDir`, `User`, `ExposedPorts`) in `phantom-config.json` inside the rootfs. On cold runs:
- **Env:** host base env (with reserved wire-carrier keys stripped and default `PATH`) → GPU env → image `Env` → `--env-file` → `-e/--env` (later entries win).
- **Command:** `--entrypoint` + CLI args override image `Entrypoint`/`Cmd` via standard OCI rules; falls back to `/bin/sh` if empty.
- **Workdir & User:** `-w/--workdir` overrides image `WorkingDir`; `-u/--user` overrides image `User` (and `-r/--root` clears it).
- **`--warm` restrictions:** `--volume`, `--device`, `--cap-add`, `--gpus`, `--entrypoint`, `--workdir`, and `--user` fail closed with `--warm`. `--env-file` and `-e/--env` are forwarded to the warm daemon (with reserved wire-carrier keys stripped).
- **Rootless user namespaces:** Automatically configures multi-UID `subuid`/`subgid` mapping via `newuidmap`/`newgidmap` when available, falling back to single-UID mapping otherwise.

The hidden `--engine` flag is a deprecated no-op — the native Linux sandbox (namespaces, `pivot_root`/`chroot`, Seccomp, Landlock, capabilities, cgroups v2) is the only engine. There is no `bwrap`, `proot`, `fuse-overlayfs`, or external OCI `--runtime` path.

### Examples

```bash
phantom run alpine sh                        # native sandbox, default profile
phantom run --profile hardened alpine sh     # no writes, no network
phantom run -n alpine apk update             # host network enabled
phantom run -e FOO=bar --env-file app.env -w /app -u nobody alpine sh
phantom run --entrypoint /bin/echo alpine hello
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
phantom session create <image> [cmd...] --name <name> [-P/--profile <profile>] [--freeze-after <secs>] [--detach] [--restart <no|on-failure|always>] [-v/--volume <src:dst[:ro|:rw]>] [--cap-add <cap>] [-e/--env <KEY=VAL|KEY>] [--env-file <path>] [-p/--publish <spec>]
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
| `create` | Start a named session inside a warm pool slot. `-P`/`--profile` selects the security profile (default `sandbox`); `--detach` runs in the background; `--freeze-after <secs>` sets idle auto-freeze duration (requires writable cgroup v2 freezer); `--restart <no\|on-failure\|always>` enables auto-restart supervision (default `no`; 1s–30s backoff, 5-attempt cap, 60s healthy reset); `-v`/`--volume` mounts host paths or named volumes (persisted across restarts); `--cap-add <cap>` retains allowlisted rootless-safe Linux capabilities (persisted across restarts); `-e`/`--env` and `--env-file` set environment variables (with `-e` overriding `--env-file`); `-p`/`--publish` forwards host ports (`host_port:guest_port[/tcp\|/udp]` or `host_ip:host_port:guest_port[/tcp\|/udp]`) |
| `list` | List active sessions (`running`, `detached`, `frozen`), command PID, daemon PID, and `RESTART` policy/count (`no`, `on-failure (N)`, `always (N)`); reaps dead records |
| `attach` | Connect to an active session, replaying up to 64 KiB of recent PTY output before streaming live stdio |
| `pause` | Freeze a detached session's cgroup (`cgroup.freeze = 1`). Refused if attached; idempotent if already paused |
| `unpause` | Thaw a frozen session's cgroup (`cgroup.freeze = 0`). Idempotent if already thawed |
| `kill` | Suppress auto-restart, terminate the session command, release the pool slot, and delete the session record |
| `checkpoint` | Dump process state (tree, memory, FDs, session upper layer) to `~/.phantom/checkpoints/<name>/` — rootless, zero-CRIU. `--leave-running` keeps the original alive; `--parent <bundle>` writes an incremental delta; `--tree` checkpoints the descendant fork tree |
| `restore` | Restore a checkpointed session into a re-confined sandbox. `--user-pid-ns`/`--preserve-pid` restore into a fresh rootless PID namespace; `--tree` restores a `--tree` bundle |
| `compact` | Compact an incremental checkpoint delta chain into a standalone bundle |

Each session writes through its own on-disk layer at `~/.phantom/layers/session-<name>/upper`, removed on `session kill` or when the command exits. Checkpoint bundles are trusted input (Linux x86_64, kernel 5.6+ `pidfd_getfd`). See [`docs/architecture/components/checkpoint-restore-v1.md`](../architecture/components/checkpoint-restore-v1.md).

## `phantom services`

Declarative TOML-native multi-service orchestration using `[services.*]` in `phantom.toml`.

```bash
phantom services up [-f/--file <phantom.toml>] [-p/--project <name>] [--dry-run] [--foreground] [--supervised] [--ready-fd <FD>] [--stop-timeout <SECS>]
phantom services down [-f/--file <phantom.toml>] [-p/--project <name>]
phantom services status [-f/--file <phantom.toml>] [-p/--project <name>] [--check]
phantom services logs [-f/--file <phantom.toml>] [-p/--project <name>] [service] [-n/--tail <lines>] [--follow] [-t/--timestamps]
phantom services validate [-f/--file <phantom.toml>]
```

| Subcommand | Purpose |
|---|---|
| `up` | Validate and start services in `depends_on` topological order as detached sessions (auto-creating missing warm pools; rolls back started sessions on failure). `--dry-run` prints the startup plan without launching. `--foreground` stays attached until `SIGINT`/`SIGTERM`, enables stack IPAM (`10.89.0.0/24`) with an embedded zero-dep UDP DNS server (`*.phantom.local`), and stops services in reverse order within `--stop-timeout` seconds (default `10`, must be `> 0`). `--supervised` overrides per-service `restart` to `no` so an external init (`runit`/`s6`/`dinit`/`systemd`) owns restarts and exits non-zero if a supervised session exits unexpectedly. `--ready-fd <FD>` (must be `>= 3`) writes a readiness newline (`\n`) to `/proc/self/fd/<FD>` for `s6` `notification-fd` / `dinit` `pipefd` |
| `down` | Stop and remove service sessions in reverse dependency order |
| `status` | Show each service's session name, image, state, PID, and restart policy/count. `--check` exits `0` only when all declared services are alive and in `running` or `detached` state (for `runit` `check` scripts) |
| `logs` | View logs for one `[service]` or all services in the stack (prefixed with `[service]`). `-n`/`--tail` defaults to `50` lines; `-t`/`--timestamps` keeps timestamps; `--follow` streams a single service's log |
| `validate` | Validate `[services.*]` definitions, volumes, `cap_add`, port specs, cross-service collisions, and print resolved startup order |

**Service `ports = [...]`:** Requires `network = true`. Port specs are validated across the entire stack via `network_rs::validate_port_specs`, failing closed on duplicate/conflicting host port bindings (including wildcard `0.0.0.0` vs `127.0.0.1` collisions). Distinct protocols (`tcp`/`udp`) on the same port are allowed.

### Init-agnostic `runit` example

`/etc/sv/myapp/run`:
```sh
#!/bin/sh
exec phantom services up -f /etc/myapp/phantom.toml --foreground --supervised --stop-timeout 15
```

`/etc/sv/myapp/check`:
```sh
#!/bin/sh
exec phantom services status -f /etc/myapp/phantom.toml --check >/dev/null
```

## `phantom images` & `phantom rmi`

```bash
phantom images [--list | --stats | --remove <IMAGE> | --prune]
phantom rmi <IMAGE>
```

| Flag / Command | Purpose |
|---|---|
| `phantom images` | List locally cached images |
| `--list` (`-l`) | Show recommended base images (distros and distroless) |
| `--stats` | Show layer sharing statistics |
| `--remove <IMAGE>` | Safely remove a specific cached local image (rejects path traversal and symlinks) |
| `--prune` | Safely remove all cached local images (fails closed before deleting if any symlink is present) |
| `phantom rmi <IMAGE>` | Top-level shorthand for `phantom images --remove <IMAGE>` |

`--list`, `--stats`, `--remove`, and `--prune` are mutually exclusive.

## `phantom save` & `phantom load`

```bash
phantom save <image> -o <file.tar[.gz]>
phantom load -i <file.tar[.gz]> [-t <tag>]
```

Exports and imports standard OCI Image Layout tarballs (`oci-layout`, `index.json`, `blobs/sha256/*`). `save` writes gzipped output when the path ends with `.gz` or `.tgz` (plain `.tar` otherwise) atomically via a temporary file and rename, printing the saved path, byte size, and layer digest. `load` auto-detects gzip compression, verifies SHA256 digests for the manifest, config, and every layer, rejects path traversal and escaping symlinks, and optionally overrides the target image reference with `-t`/`--tag`.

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
- `PHANTOM_PORTS` — carries JSON-serialized `PortForwardSpec` entries to the warm daemon for session and service `-p/--publish` / `ports = [...]` (re-validated by daemon and stripped before child and sibling exec).
- `PHANTOM_STATE_DIR` — overrides the persistent state directory (precedence: `PHANTOM_STATE_DIR` → default home subdir; empty or NUL values ignored).
- `PHANTOM_RUNTIME_DIR` — overrides the runtime directory without assuming `/run/user/$UID` exists (precedence: `PHANTOM_RUNTIME_DIR` → `XDG_RUNTIME_DIR` → default fallback; empty or NUL values ignored).
- `NOTIFY_SOCKET` — optional readiness/stopping datagram socket (sends `READY=1` / `STOPPING=1` best-effort with no `libsystemd` dependency; empty, NUL, and `@` abstract namespace sockets are ignored).
- `PHANTOM_CONFIG` — overrides default config file discovery.
- `PHANTOM_LOG_JSON` — set to `1` or `true` for JSON-formatted log lines.
- `HOME` — preserved across `sudo -E` re-exec when elevated privileges are requested.
