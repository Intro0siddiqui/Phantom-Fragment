# Native Cold Executor

Status: implemented (sole cold image engine). Owner: CLI + security stack. Last verified
against `24ad3795` (2026-12-24); the Verified behaviour table below is the historical
measurement record from kernel 6.12 / alpine 3.24.

## Why

The native engine runs cold OCI image fragments directly on Linux kernel primitives
without shelling out to external sandbox wrappers: user (unless `--root`), mount, PID,
IPC, UTS, and (when network is disabled) network namespaces, a per-fragment overlay
layer, `/proc`, `/dev`, `/tmp`, `/run`, `/var/tmp`, then Landlock → capability
drop/`no_new_privs` → seccomp → `execvpe`.

It shares the exact security-stack implementation (`engine/sandbox.rs`) used by the warm
mother, so cold and warm enforce identical Landlock, capability, and seccomp logic.

## Goals

- One native execution path for cold image runs: namespaces, per-fragment overlay layer
  (read-only bind when `file_write = false`), mounts, optional delegated cgroup v2
  limits, then Landlock → capability drop/`no_new_privs` → seccomp → `execvpe`.
- Reuse the security-stack code (`engine/sandbox.rs`) that the warm mother uses; do not
  fork a second implementation.
- Fail closed on any confinement error or missing kernel primitive; never silently
  weaken isolation.

## Non-goals

- Replacing the warm mother. Warm stays a pre-sandboxed long-lived process; cold is a
  one-shot sandbox.
- BPF-LSM attachment. `bpf-lsm-rs`/Aya is not linked into `phantom-cli`; the optional
  standalone helper lives in `src/security/bpf-lsm/bpf-lsm-zig/`.
- Detached lifecycle surface: detached sessions, `exec`/`attach`, and output streaming
  live in the warm daemon/session layer.

## Process layout

```text
phantom (CLI)                    host pid namespace
  └─ sandbox child               pdeathsig, cgroup join, unshare + maps, then forks
       └─ reaper                 first process in the new pid namespace (PID 1)
            └─ command child     Landlock + [uid/gid drop if --root] + caps + seccomp, execvpe (PID 2)
```

Two kernel facts force this shape:

- `/proc` can only be mounted from inside the PID namespace that owns it. After
  `unshare(CLONE_NEWPID)` the caller is still in the old namespace, so the mount must
  happen after the fork, in the reaper.
- The command cannot be PID 1. PID 1 ignores signals it has no handler for, so a
  `SIGTERM` sent to the namespace would be lost. The reaper installs handlers, forwards
  `SIGTERM`/`SIGINT`/`SIGHUP`/`SIGQUIT` to the command, reaps it and exits with its
  status. It also dies with its parent (`PR_SET_PDEATHSIG(SIGKILL)`), which tears down
  the PID namespace and therefore the command.

## Execution sequence

Parent (the `phantom` CLI):

1. Resolve the profile to `ChildPolicy { file_write, seccomp }` and the image user to
   `(inside_uid, inside_gid)` via the image's own `/etc/passwd` and `/etc/group`.
2. Prepare `RootSetup` mount paths against the overlay `merged` root (or `rootfs` in
   tests without a layer), including user bind mounts/volumes (`spec.volumes`) and
   `/etc/resolv.conf` when network is enabled.
3. Prepare `ChildLayer` when `spec.layer` is `Some`.
4. When `!spec.limits.is_empty()`, create a delegated cgroup v2 leaf via
   `cgroups_rs::CgroupManager::new_delegated("phantom_cold_<pid>_<counter>")` and write
   `memory.max`, `cpu.max` (`cpu_quota` or `cpu_count`), and `pids.max` as configured.
   On drop, `destroy_cgroup_with_kill_retry` removes the cgroup, falling back to
   `cgroup.kill` + 25 ms sleep + retry on `EBUSY`.
5. Create a sync pipe, record `cli_pid`, and `fork(2)`.

Sandbox child (stays in the host PID namespace):

1. `PR_SET_PDEATHSIG(SIGKILL)` and verify `getppid() == cli_pid`.
2. If a cgroup was created, write `"0"` to its `cgroup.procs` before `unshare`/`chroot`
   so the reaper and command inherit its limits (fail-closed on open/write failure).
3. `unshare(CLONE_NEWNS | CLONE_NEWPID | CLONE_NEWIPC | CLONE_NEWUTS |
   (privileged_root ? 0 : CLONE_NEWUSER) | (network ? 0 : CLONE_NEWNET))`.
4. When not `--root`: write `/proc/self/setgroups` = `deny`, then `uid_map`/`gid_map`
   as `"<inside> <outside> 1"`.
5. `mount(NULL, "/", NULL, MS_PRIVATE | MS_REC, NULL)`.
6. `fork(2)`; the child is PID 1 of the new namespace.

Reaper (PID 1):

1. `PR_SET_PDEATHSIG(SIGKILL)`.
2. Mount `child_layer` (per-fragment overlay upper or read-only bind).
3. Create mount-point directories (`proc`, `tmp`, `run`, `var/tmp`, `dev`) on the host
   path of the root (skipped on read-only roots so the shared lower image is never
   mutated).
4. Mount `tmpfs` on `/dev`, `/tmp`, `/run`, `/var/tmp`, and `proc` on `/proc`.
5. Recreate `/dev/pts` and `/dev/shm` on the fresh tmpfs, bind the 6 host device nodes
   (`null`, `zero`, `full`, `random`, `urandom`, `tty`) over empty files, mount
   `devpts` with `newinstance,ptmxmode=0666,mode=0620` (falling back to a read-only bind
   of host `/dev/pts`), symlink `/dev/ptmx` → `pts/ptmx`, and mount `tmpfs` on
   `/dev/shm`.
6. Bind `/etc/resolv.conf` when network is enabled, and apply user volumes/bind mounts
   (`volume_spec::mount_and_seal_binds`).
7. If read-only, seal the layer read-only (`layer.seal_read_only()`).
8. `kernel_rs::chroot_chdir(rootfs)`.
9. `fork(2)` the command, install forwarding handlers for `SIGTERM`/`SIGINT`/`SIGHUP`/
   `SIGQUIT`, close `report_fd`, `waitpid`, and exit with the command's status.

Command child (PID 2):

1. Landlock (`apply_child_landlock(policy.file_write)`).
2. Under `--root` (no user namespace): call `setgroups(0, NULL)`, `setgid(inside_gid)`,
   and `setuid(inside_uid)` before dropping `CAP_SETGID`/`CAP_SETUID`.
3. Drop the capability bounding set, clear capability sets, and set `no_new_privs`
   (`drop_child_capabilities(last_cap)` → `kernel_rs::drop_caps`).
4. Install the seccomp filter (`seccomp_rs::apply_profile(policy.seccomp)`).
5. `execvpe` with the request argv and envp.

Errors are sent over the sync pipe tagged `b'U'` (`NativeFailure::Unsupported`) or
`b'F'` (`NativeFailure::Fatal`). Both fail the run — there is no fallback engine.

### Mounts are made before the root switch

Bind-mounting through `/proc/self/fd/<n>` fails here with `EINVAL` because inside the
new root the magic link resolves to the same path it is being mounted onto. The reaper
therefore mounts through host paths first and calls `chroot`/`chdir` afterwards.

### Supplementary groups

In unprivileged user namespaces, writing `gid_map` requires `setgroups=deny`, which
permanently blocks `setgroups(2)`. Host supplementary groups remain in the group list
but are unmapped (appearing as gid `65534` and granting nothing). Under `--root` (no
user namespace), `setgroups(0, NULL)` explicitly clears them before dropping caps.

## Engine selection & build sandbox

- `EngineChoice` (`src/cli/phantom-cli/src/engine/mod.rs`) has a single variant:
  `Native`.
- `--engine` is a hidden deprecated no-op on `phantom run`.
- `--wasm` / `.wasm` targets run through `execution-rs` (requires `--features wasm`).
- `phantom build` uses the same native Linux namespace pattern (no external wrappers)
  in `src/tools/phantom-build/src/sandbox.rs`, sharing the network namespace so `RUN`
  instructions can fetch packages.
- If `unshare` or mounts fail because unprivileged user namespaces are disabled on the
  host, `commands/run.rs` exits with an error advising the user to enable
  `kernel.unprivileged_userns_clone=1` (and AppArmor profile) or re-run with
  `sudo --root`.

## Landlock enforcement scope

`LandlockContext` requests `LANDLOCK_RESTRICT_SELF_TSYNC` (Landlock ABI 8, kernel 6.7+)
via `.all_threads(true)`, so a ruleset covers every thread in the process:

| Kernel ABI | Behaviour |
|---|---|
| >= 8 | ruleset applies to all threads; `RestrictionStatus::all_threads` is `true` |
| < 8 | `CompatLevel::BestEffort` drops the flag instead of failing; only the applying thread and its children are restricted, and a warning is logged |

Phantom applies Landlock in a freshly forked single-threaded child, where both scopes
are equivalent; TSYNC is defence in depth.

## Code layout

- `src/cli/phantom-cli/src/engine/sandbox.rs`: shared `ChildPolicy`,
  `resolve_child_policy`, `seccomp_profile_for`, `apply_child_landlock`,
  `drop_child_capabilities`, `write_proc_file`. Shared with `daemon/warm/`.
- `src/cli/phantom-cli/src/engine/native.rs`: `NativeSpec`, `NativeFailure`,
  `LayerRuntime`, `execute`, `run_sandbox`, `run_reaper`, `run_command`,
  `destroy_cgroup_with_kill_retry`.
- `src/cli/phantom-cli/src/engine/mod.rs`: `EngineChoice { Native }`.
- `src/cli/phantom-cli/src/commands/run.rs`: CLI flags, uid/gid resolution, env,
  volumes, cgroup limits, and `native::execute` invocation.
- `src/tools/phantom-build/src/sandbox.rs`: native namespace sandbox for `phantom build`.

## Verified behaviour (historical)

Measured on Void Linux, kernel 6.12, unprivileged user, alpine 3.24 rootfs:

| Check | Result |
|-------|--------|
| `phantom run alpine true` | exit 0 |
| `cat /etc/alpine-release` | `3.24.3` |
| `id` | `uid=0(root) gid=0(root)` |
| `sh -c 'exit 42'` | exit 42 |
| hardened `touch /denied.txt` | `Operation not permitted`, no file created |
| sandbox `touch /allowed.txt` | exit 0, file created |
| hardened `echo hi > /dev/null` | works (device rules added to Landlock) |
| hardened network | 1 link, 0 routes |
| `-n` | 3 routes, public resolv.conf |
| `/proc/self/status` | `NoNewPrivs: 1`, `Seccomp: 2`, `CapEff: 0` |
| command PID | 2; `/proc/1/comm` is `phantom` |
| `SIGTERM` to the CLI | exit 143, no leftover processes |

## Known gaps

- BPF-LSM is not attached (`bpf-lsm-rs` is not linked into `phantom-cli`).
- Cold cgroup creation depends on a delegated cgroup v2 subtree on the host; if
  `CgroupManager::create` fails, the run logs a warning and continues without caps.
- `exec`/`attach` exist only as session operations in the warm daemon; cold runs
  inherit the CLI's stdio.
