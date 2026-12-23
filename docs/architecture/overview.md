# Technical Overview

Status: index. Last verified against `885a3bb` (2026-12-24 merge: this page absorbed
the `docs/README.md` index and the roadmap's status table; measured numbers below are
pointers, not copies).

This page is a map, not a specification. Each claim below has a document behind it; if
the two disagree, the component document is correct and this page is stale.

## What Phantom Fragment is

A rootless container runtime for Linux. It runs OCI images as process trees in private
kernel namespaces, applies a security stack to the process that actually runs untrusted
code, and needs no root, no image daemon and no per-container supervisor.

The three primitives:

- **namespaces** — what the process can see,
- **Landlock** — which files it can touch,
- **seccomp** — which syscalls it can make,

plus capability dropping and `no_new_privs` so those restrictions survive `execve`.

## Measured, on one machine

Canonical numbers live in `README.md` (Performance) and
[warm-exec-v2](components/warm-exec-v2.md) — this page intentionally does not copy
them, since copied tables drift (an earlier copy here read 3.1 ms cold / 224 ms
podman / ~19 MB binary; superseded). Current headline, 2026-12-23 release on this
host: cold `run alpine true` ~9–11 ms median, warm ~7.1 ms, rootless podman
`run --rm alpine true` ~390 ms, binary ~9 MB dynamically linked. Cold's remaining
cost is process startup plus the sandbox itself (`unshare` with uid/gid maps,
mounts, `chroot`, Landlock, capability drop, seccomp, `execve`); the image puller
and store are now built only inside `pull()`, not on every cached run.


## How a run is dispatched

```text
phantom run <image> <cmd>
├── --wasm / *.wasm   -> Wasmtime (wasm-rs)
├── --warm            -> listener -> mother fragment -> fork + exec
├── --zygote          -> pre-fork spawn pool, mount ns + pivot_root (no seccomp/Landlock/caps)
├── --proot           -> proot emulation (no namespaces)
├── --overlay         -> fuse-overlayfs + bwrap
├── --runtime <r>     -> hand the bundle to an OCI runtime
├── --root            -> bwrap as uid 0 (needs sudo)
└── default           -> native engine (full stack)
                         bwrap fallback (namespaces only, never for a confined profile)

phantom session <subcommand>
├── create|attach|pause|unpause|kill -> warm daemon -> dedicated session mother (pty + cgroup)
└── checkpoint|restore|compact -> rootless zero-CRIU bundle in ~/.phantom/checkpoints/<name>/
```

`--engine auto|native|bwrap` selects the backend explicitly. `auto` falls back to bwrap
only when the host cannot provide a namespace or mount primitive; a Landlock, seccomp,
capability or exec failure is fatal and never falls back.

## Documents

| Document | Covers |
|---|---|
| [native-executor](components/native-executor.md) | the default cold engine: process layout, mounts, verified behaviour, gaps |
| [warm-exec-v2](components/warm-exec-v2.md) | what warm is, the two methods, the session save/resume design (attach + pause + checkpoint), protocol, known limitations |
| [checkpoint-restore-v1](components/checkpoint-restore-v1.md) | rootless zero-CRIU checkpoint/restore: bundle format, restorer trampoline, capabilities and limits |
| [adaptive-execution](components/adaptive-execution.md) | `execution-rs`: mode selection and the host fork-exec path |
| [memory-discipline](components/memory-discipline.md) | the Zig buffer pool, KSM and NUMA |
| [policy-dsl](components/policy-dsl.md) | YAML policy -> seccomp/Landlock rules |
| [CLI reference](../usage/cli-reference.md) | every subcommand |
| [configuration](../CONFIGURATION_GUIDE.md) | `phantom.toml` profiles and `[services.*]` |
| [migration](../migration/from-docker.md) | coming from Docker/Podman |
| [CHANGELOG](../CHANGELOG.md) | version history |
| [AGENTS.md](../../AGENTS.md) | build/test commands, conventions, workspace layout (incl. the testing guide) |

## What is not built

Stated here so no other page has to imply otherwise:

- There is no top-level `phantom exec`/`attach`; exec/attach exist as session operations (`phantom session attach`, daemon SessionExec sibling fork).
- Warm serves one command per fragment at a time; interactive runs use a client-owned pty.
- The cold path creates no cgroup, so profile memory/CPU limits are unenforced.
- BPF-LSM is not attached to image runs.
- Pulled images carry no `ENTRYPOINT`/`CMD`/`USER`; only `phantom build` images do.
- Volumes (`-v/--volume`, not with `--warm`/`--zygote`) and rootless zero-CRIU checkpoint/restore (`phantom session checkpoint|restore`, Linux x86_64, kernel 5.6+) exist; no image export/import, and no compose up/down command for `[services.*]` (validation + `depends_on` ordering only).

Future directions (planned, not built — formerly `roadmap/README.md`): io_uring/Zig
proactor I/O (today: `std::fs`/`tokio::fs`), a KVM backend (today: process
isolation), semi-mother warm pools (today: full mother per pool/image), and pool
memory trimming (`trim_idle_memory` exists in the pre-fork pool; no measured
~5 MB idle target).
