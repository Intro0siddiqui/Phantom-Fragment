# Adaptive Execution Modes

Status: implemented. Last verified against `24ad3795` (2026-12-24).

`execution-rs` answers two questions: **which mode** a workload should run in, and
**how to spawn it** once the mode is chosen. It is not the container confinement layer —
that lives in `engine/sandbox.rs` and is shared by the native cold engine and the warm
mother. `execution-rs` decides, then either runs via the zygote pool, Wasmtime, or
applies policies itself on the host fork-exec path.

## Modes

```rust
// src/core/execution/execution-rs/src/lib.rs
pub enum ExecutionMode {
    Sandbox,   // default
    Hardened,  // seccomp + no network + read-only rootfs
    Wasm,      // Wasmtime/WASI (requires --features wasm)
}
```

The modes are not three isolation technologies. `Sandbox` and `Hardened` run the same
native sandbox with a different `ChildPolicy`; `Wasm` is a different runtime entirely.

| Mode | Runtime | Landlock | seccomp profile | Network | Rootfs |
|---|---|---|---|---|---|
| `Sandbox` | native namespaces | yes, write allowed where the profile permits | `default` | on unless `-n` | writable |
| `Hardened` | native namespaces | yes, no write | `hardened` (denies `clone3` with `ENOSYS`) | off | read-only |
| `Wasm` | Wasmtime (feature `wasm`) | n/a (WASI capability model) | `strict` mapping exists, not applied to a process | n/a | n/a |

## Optional Cargo features

In `src/core/execution/execution-rs/Cargo.toml`:

- `default = ["numa"]`
- `numa` — enables `NumaManager::bind_node` calls in `apply_hardware_isolation`
- `wasm = ["dep:wasm-rs"]` — enables `spawn_wasm`; without it, `spawn_wasm` returns an error requiring `--features wasm`
- `bpf-lsm = ["dep:bpf-lsm-rs", "security-rs/bpf-lsm"]` — optional; **not** enabled by default and **not** linked into `phantom-cli`

## Mode selection

```rust
pub fn select_mode(&self, risk: &RiskProfile, _perf: &PerformanceProfile) -> ExecutionMode {
    if risk.untrusted_source && !risk.privileged_ops {
        return ExecutionMode::Wasm;
    }
    if risk.untrusted_source || (risk.privileged_ops && risk.network_access) {
        return ExecutionMode::Hardened;
    }
    self.default_mode
}
```

`RiskProfile` carries `network_access`, `file_write`, `privileged_ops` and
`untrusted_source`. Untrusted-but-unprivileged workloads select `Wasm`; untrusted
workloads that also request privileged ops (or privileged + network) select `Hardened`.
`Wasm` is also reachable directly via a `wasm` profile or a `.wasm` command.

`PerformanceProfile` is accepted but unused (`_perf`). Mode is decided by risk only.

## Spawning

```rust
pub fn spawn(
    &self,
    mode: ExecutionMode,
    command: &str,
    hardware: Option<&HardwareProfile>,
    security_policy: Option<&SecurityPolicy>,
) -> Result<SpawnOutcome, PhantomError>
```

- `Sandbox | Hardened` → `spawn_sandboxed`.
- `Wasm` → `spawn_wasm` (Wasmtime via `wasm-rs` when built with `--features wasm`; `max_memory_mb` from `HardwareProfile`).

`spawn_sandboxed` has two paths:

1. **Zygote fast path**, taken only when `mode == ExecutionMode::Sandbox && security_policy.is_none() && hardware.is_none()`. The zygote child applies namespace isolation only, so seccomp/Landlock/capabilities cannot be installed there.
2. **Host fork-exec**, which blocks signals across `fork`, applies `apply_security_policies(mode)`, optional `SecurityManager::apply_container_security`, and optional `apply_hardware_isolation(hw)` in the child immediately before `execvp`.

This is a **host** fork-exec: mount/PID namespaces and a rootfs are *not* created here.
For image runs the CLI uses `engine/native.rs` instead. This path is what
`phantom run <command>` (no image) uses.

`apply_hardware_isolation` applies CPU affinity (`memory_rs::set_cpu_affinity`) and,
under `#[cfg(feature = "numa")]`, NUMA node binding (`memory_rs::NumaManager::bind_node`).
Cgroup limits are applied separately in the parent (`apply_cgroup_limits`) via
`CgroupManager::new` (not `new_delegated` — unlike the cold native image path).

## Where the stack is actually applied

| Path | Who applies Landlock / caps / seccomp |
|---|---|
| `phantom run <image>` (default) | `engine/native.rs` in the command child, just before `execvpe` |
| `phantom run --warm` | the mother, once at pool fill; each request is a plain `fork` + `exec` |
| `phantom run <command>` (no image) | `execution-rs::spawn_sandboxed` in the forked child |
| `--zygote` with a policy | refused — the CLI bails, listing what the zygote path cannot enforce (fail closed) |

## Gaps

- `Wasm` gets no Landlock and no seccomp; it relies on WASI capabilities.
- The host fork-exec path has no mount/PID namespaces or rootfs switch.
- `PerformanceProfile` is unused today.
