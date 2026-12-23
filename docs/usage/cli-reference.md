# CLI Reference

Status: current for `phantom run`. `phantom <command> --help` is authoritative — this
page documents the flags whose behaviour is not obvious, not every flag.

## Commands

| Command | Purpose |
|---|---|
| `run` | execute a command in a fragment (image or host command) |
| `create` | register a fragment (not a container yet — see below) |
| `list` | list registered fragments |
| `logs` | read `~/.phantom/logs/<name>.log` |
| `destroy` | remove a fragment (module: `commands/delete.rs`) |
| `stop` | stop a running fragment |
| `restart` | restart a fragment |
| `inspect`, `status`, `monitor` | fragment detail, summary, live view |
| `update` | change a fragment's configuration |
| `health` | system health checks |
| `metrics` | Prometheus metrics; optionally serve them |
| `clean` | remove rootfs images and cached state |
| `images`, `search` | local images; Docker Hub search |
| `build` | build an image from a Fragmentfile |
| `migrate` | import from Docker/Podman |
| `network` | `list`, `up`, `add-ip`, `create-veth` |
| `volume` | volume management |
| `profile` | list and inspect profiles |
| `warm` | warm pool: `create`, `list`, `remove`, benchmark mode |
| `session` | named sandboxed fragment sessions (`create`, `list`, `attach`, `pause`, `unpause`, `kill`) |
| `security` | `scan` an image; `explain` the model |
| `registry` | registry credentials/endpoints |
| `debug` | inspection helpers |
| `benchmark` | run the performance suite |
| `explain` | print the security model |

## `phantom run`

```bash
phantom run [OPTIONS] IMAGE [COMMAND...]
phantom run [OPTIONS] COMMAND...          # no image: host fork-exec
```

| Flag | Short | Meaning |
|---|---|---|
| `--profile <p>` | `-p` | `direct`, `sandbox`, `hardened`, `wasm`. Defaults to `sandbox` for cold runs; the warm path uses the pool's bound profile |
| `--engine <e>` | | `auto` (default), `native`, `bwrap`. Image runs only |
| `--network` | `-n` | keep the host network namespace and resolv.conf |
| `--root` | `-r` | real uid 0 via bwrap (requires sudo) |
| `--proot` | | proot emulation, no namespaces |
| `--overlay` | | fuse-overlayfs + bwrap |
| `--runtime <r>` | | hand the bundle to an OCI runtime |
| `--wasm` | | run a `.wasm` module via Wasmtime |
| `--warm` | | use a warm pool (beta; pty for interactive runs, one command per fragment); the pool shares one upper layer per image |
| `--upper-size <mib>` | | per-run upper layer cap for cold runs; default `512` (`DEFAULT_UPPER_SIZE_MB`) |
| `--zygote` | | use the pre-fork spawn pool (skipped if a policy is set; not a sandbox, and not fragment resume) |
| `--no-pull` | | do not pull the image if it is missing (unused by `--warm`: a warm fragment already owns its rootfs) |
| `--verify` | | verify layer SHA256 on pull (unused by `--warm`, which pulls nothing) |
| `--config <path>` | | alternate config file |

### Engine selection

`--engine auto` (default) uses the native sandbox and falls back to bubblewrap **only**
when the host cannot provide a namespace or mount primitive. A Landlock, seccomp,
capability or `execve` failure is fatal and never falls back, and a profile that requires
confinement (`hardened`, `file_write = false`, non-default seccomp) never falls back
either.

`--engine native` cannot be combined with `--proot`, `--overlay`, `--runtime`, `--root`
or `--wasm`; those are rejected rather than silently ignored.

### Examples

```bash
phantom run alpine sh                        # native engine, sandbox profile
phantom run -p hardened alpine sh            # no writes, no network
phantom run -n alpine apk update             # network enabled
phantom run --engine bwrap alpine sh         # force the fallback engine
phantom run --warm alpine true               # warm pool (exit code only)
phantom run --wasm app.wasm                  # WASM module
phantom run sh -c 'uname -a'                 # no image: host fork-exec
```

## `phantom create` — read this before using it

`create` is **not** a container yet. It fork-execs `sleep 999999999` on the host with
seccomp, Landlock and capabilities applied to the child, but with no namespaces and no
rootfs, then records that pid in `~/.phantom/registry.json`. There is no `exec` into it
and no `-d`/`--name` on `run` to produce one. Treat `create`/`list`/`destroy` as registry
bookkeeping until the lifecycle work lands.

## `phantom session`

Named sandboxed fragment sessions keep running after the client disconnects and can be
reattached or paused on demand. Sessions run inside a dedicated warm mother fragment with
a daemon-owned PTY and a 64 KiB bounded ring buffer scrollback.

```bash
phantom session create <image> [cmd...] --name <name> [-p profile] [--freeze-after <secs>] [--detach]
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
| `create` | Start a named session inside a warm pool slot. `--detach` runs in the background. `--freeze-after <secs>` sets idle auto-freeze duration |
| `list` | List active sessions, showing image, state (`running`, `detached`, `frozen`), command PID, and daemon PID. Reaps dead records |
| `attach` | Connect to an active session, replaying up to 64 KiB of recent PTY output before streaming live stdio |
| `pause` | Pause a detached session by freezing its cgroup (`cgroup.freeze = 1`). Refused if the session is currently attached; idempotent if already paused |
| `unpause` | Unpause a frozen session by thawing its cgroup (`cgroup.freeze = 0`). Idempotent if already thawed |
| `kill` | Terminate the session command, release the pool slot, and delete the session record |
| `checkpoint` | Dump process state (tree, memory, FDs, session upper layer) to `~/.phantom/checkpoints/<name>/` — rootless, zero-CRIU. `--leave-running` keeps the original alive; `--parent <bundle>` writes an incremental delta; `--tree` checkpoints the descendant fork tree. Refused while attached |
| `restore` | Restore a checkpointed session from its bundle into a re-confined sandbox, then `session attach` reconnects. `--user-pid-ns`/`--preserve-pid` restore into a fresh rootless PID namespace; `--tree` restores a `--tree` checkpoint |
| `compact` | Compact an incremental checkpoint delta chain into a standalone bundle |

*Note*: Live sessions are processes (or frozen address spaces) in memory and die with
their supervising daemon or host reboot. `session checkpoint` writes a bundle to disk
that survives both; restore re-applies sandbox confinement. Bundles are trusted input,
checkpoint/restore is Linux x86_64 + kernel 5.6+ (`pidfd_getfd`), and restore latency is
unmeasured on this host. See `docs/architecture/components/checkpoint-restore-v1.md`.
Each session writes through its own on-disk layer, visible while alive at
`~/.phantom/layers/session-<name>/upper`; it is removed on `session kill` or when the
command exits, and the image is untouched.

## `phantom warm`

```bash
phantom warm create <image> [size] [-p profile] [--max-sessions <n>]  # build a pool
phantom warm list                                                     # pools and their state
phantom warm remove <image>                                          # tear down (and kill the daemon)
phantom warm                                                         # benchmark mode
```

`-p` binds the profile at pool creation. A later `phantom run --warm -p <other>` is a hard
error, not a silent downgrade to cold.

`--max-sessions` (default 16) configures the maximum concurrent sessions per daemon slot.
When creating a session, it consumes a slot entry in pool metadata; several sessions can
share one daemon slot up to `--max-sessions`. Normal `phantom run --warm` skips any slot
currently hosting active sessions, falling back to cold execution if all slots are occupied.

Warm pools are shared sandboxes: every command in a pool writes through the pool's upper
layer (`~/.phantom/layers/pool-<image>`); the image itself is never modified. Sessions are
the exception — each gets an isolated `layers/session-<name>` layer.

## Exit codes

`run` propagates the command's exit status. A failure inside the sandbox setup reports
`127` (the command was never executed). Signals are forwarded, so a `SIGTERM` to the CLI
exits `143`.

## Environment

`PHANTOM_PROFILE` carries the requested profile to the warm daemon, which strips it
before exec. `HOME` is preserved across the sudo re-exec used for BPF-LSM.
