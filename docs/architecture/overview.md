# Technical Overview

Status: index. Last verified against `c0869dc8` (2027-01-02). License: `GPL-2.0-or-later`.

This page is a map, not a specification. Each claim below has a document behind it; if
the two disagree, the component document is correct and this page is stale.

## What Phantom Fragment is

A rootless container runtime for Linux. It runs OCI images as process trees in private
kernel namespaces, applies a security stack to the process that actually runs untrusted
code, and needs no root, no image daemon and no per-container supervisor.

The core isolation primitives:

- **namespaces** — what the process can see (user, mount, PID, IPC, UTS, and network when disabled),
- **Landlock** — which files it can touch,
- **seccomp** — which syscalls it can make,
- **cgroups v2** — delegated resource caps (`memory.max`, `cpu.max`, `pids.max`) when limits are configured,

plus capability dropping and `no_new_privs` so those restrictions survive `execve`.

## Measured, on one machine

Canonical numbers live in `README.md` (Performance) and
[warm-exec-v2](components/warm-exec-v2.md) — this page intentionally does not copy
them, since copied tables drift. Cold's remaining cost is process startup plus sandbox
setup (`unshare` with uid/gid maps, mounts, `chroot`, Landlock, capability drop,
seccomp, `execve`); the image puller and store are built only inside `pull()`.

## How a run is dispatched

```text
phantom run <image> <cmd>
├── --wasm / *.wasm   -> Wasmtime via execution-rs (optional Cargo feature `wasm`)
├── --warm            -> unified epoll supervisor (supervisor.sock) -> single-use mother fragment (replenished async) -> fork + exec
├── --root            -> native engine as true host root (needs sudo; skips CLONE_NEWUSER)
└── default           -> native engine (sole container engine: namespaces + overlayfs
                         + Landlock + caps + seccomp + optional delegated cgroup v2)

phantom build
└── RUN instructions  -> native Linux namespaces via src/tools/phantom-build/src/sandbox.rs

phantom session <subcommand>
├── create|attach|pause|unpause|kill -> unified epoll supervisor (supervisor.sock) -> dedicated session mother (pty/pipes + cgroup + optional --restart)
└── checkpoint|restore|compact       -> rootless zero-CRIU bundle in ~/.phantom/checkpoints/<name>/
```

`--engine` is a hidden deprecated no-op accepting only `native`. There is no external
container-runtime fallback: if the host lacks unprivileged user namespaces or mount
primitives, the native engine returns an error instructing the user to enable user
namespaces or re-run with `sudo --root`.

## Optional Cargo features

In `src/cli/phantom-cli/Cargo.toml`, `default = []`:

- `debug` — enables `phantom-debug` (`src/monitoring/debug/debug-rs`)
- `migrate` — enables `phantom-migrate` (`src/tools/phantom-migrate`)
- `scanner` — enables `security-scanner` (`src/storage/security-scanner`)
- `full` — enables `debug`, `migrate`, and `scanner`
- `docker-api` — enables the optional Docker-compatible HTTP/UDS API (`phantom api`)
- `wasm` — enables `execution-rs/wasm` (`src/core/wasm-rs`)

`bpf-lsm` (`bpf-lsm-rs`/Aya) is optional in `execution-rs` and `security-rs` and is
**not** linked into `phantom-cli`. The standalone optional Zig/C helper lives in
`src/security/bpf-lsm/bpf-lsm-zig/` (`phantom-bpf-helper` + `phantom_lsm.bpf.o`).

## Documents

| Document | Covers |
|---|---|
| [native-executor](components/native-executor.md) | the sole cold engine: process layout, mounts, cgroup v2 limits, verified behaviour, gaps |
| [warm-exec-v2](components/warm-exec-v2.md) | what warm is, the two methods, session save/resume (attach + pause + checkpoint), protocol, known limitations |
| [checkpoint-restore-v1](components/checkpoint-restore-v1.md) | rootless zero-CRIU checkpoint/restore: bundle format, restorer trampoline, kernel invariants and limits |
| [adaptive-execution](components/adaptive-execution.md) | `execution-rs`: mode selection, optional features, and the host fork-exec path |
| [memory-discipline](components/memory-discipline.md) | Rust `BufferPool`, Zig NUMA/KSM helpers (`memory-zig`), and CPU affinity |
| [policy-dsl](components/policy-dsl.md) | YAML policy -> seccomp BPF, Landlock rules, and validated cgroup limits |
| [CLI reference](../usage/cli-reference.md) | every subcommand |
| [configuration](../CONFIGURATION_GUIDE.md) | `phantom.toml` profiles and `[services.*]` |
| [migration](../migration/from-docker.md) | coming from Docker/Podman |
| [CHANGELOG](../CHANGELOG.md) | version history |
| [AGENTS.md](../../AGENTS.md) | build/test commands, conventions, workspace layout |

## What is not built

Stated here so no other page has to imply otherwise:

- There is no top-level `phantom exec`/`attach`; exec/attach exist as session operations (`phantom session attach`, daemon SessionExec sibling fork).
- Warm serves one command per fragment at a time; interactive runs use a client-owned pty.
- BPF-LSM is not attached to image runs (`bpf-lsm-rs` is not linked into `phantom-cli`; `bpf-lsm-zig` is standalone and optional).
- Volumes (`-v/--volume` on cold `run`, `session`, and `services`), OCI `ImageConfig` persistence (`ENTRYPOINT`/`CMD`/`Env`/`WorkingDir`/`USER`), OCI tarball `save`/`load`, `phantom services up|down|status|logs|validate`, and rootless zero-CRIU checkpoint/restore (`phantom session checkpoint|restore`, Linux `x86_64`, kernel 5.6+) are all implemented.

Future directions (planned, not built): io_uring/Zig proactor I/O (today:
`std::fs`/`tokio::fs`), a KVM backend (today: process isolation), semi-mother warm
pools (today: full mother per pool/image), and pool memory trimming
(`trim_idle_memory` exists in the pre-fork pool).
