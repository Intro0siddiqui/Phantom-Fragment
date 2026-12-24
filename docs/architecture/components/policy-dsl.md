# Policy DSL

Status: implemented for seccomp, Landlock, and validated cgroup limits. Last verified
against `24ad3795` (2026-12-24).

`policy-dsl-rs` (`src/security/policy-dsl-rs/src/lib.rs`) turns a YAML policy into a
`CompiledPolicy` containing:

- `seccomp_filter: Option<Vec<u8>>` — libseccomp BPF bytecode,
- `landlock_rules: Vec<CompiledLandlockRule>` — `(path, access_mask)` pairs,
- `cgroups: Option<CgroupPolicy>` — validated resource limits (`pids_limit`, `memory_limit_mb`, `cpu_quota`, `io_limits`).

There is no AOT cache, no dependency resolver/optimizer, and no BPF-LSM generation.

## Policy format

```yaml
name: production-hardened
version: "1"
seccomp:
  default_action: kill
  rules:
    - syscall: read
      action: allow
    - syscall: openat
      action: errno          # returns EPERM (1)
      args:                  # optional conditional argument constraints
        - index: 1
          op: eq             # eq, ne, gt, ge, lt, le, masked_eq
          value: 0
          # mask: 0xff       # required when op == masked_eq
landlock:
  rules:
    - path: /usr
      access: [read, execute]
    - path: /tmp
      access: [read, write, read_dir, remove]
cgroups:
  pids_limit: 64
  memory_limit_mb: 256
  cpu_quota: 0.5             # must be finite and >= 0.0
```

Supported seccomp actions (for both `default_action` and `rule.action`): `allow`, `kill`
(`ScmpAction::KillThread`), `trap`, `errno` (`EPERM`), `log`. Unrecognised values return
an `Err(PhantomError::Internal(...))` — they do **not** fall back to `kill`.

Supported seccomp argument comparison ops (`SyscallArg.op`): `eq`, `ne`, `gt`, `ge`,
`lt`, `le`, `masked_eq` (requires `mask`).

Supported Landlock access names: `read`, `write`, `execute`, `read_dir`, `remove`,
`make_char`, `make_block`, `make_reg`, `make_sock`, `make_fifo`, `make_dir`, `make_sym`,
`refer`, `truncate`, `ioctl_dev`. Unrecognised values return an `Err`.

## Compilation

```rust
let mut compiler = PolicyCompiler::new();
let name = compiler.load_yaml(yaml)?;     // returns the policy name
let compiled: CompiledPolicy = compiler.compile(&name)?;
// compiled.seccomp_filter: Option<Vec<u8>>
// compiled.landlock_rules: Vec<CompiledLandlockRule> { path, access_mask }
// compiled.cgroups: Option<CgroupPolicy>
```

Seccomp rules are added in order to a `libseccomp` `ScmpFilterContext` and exported with
`export_bpf`. Because some libseccomp builds lack `export_bpf_mem`, export goes through
an exclusive (`create_new(true)`, mode `0o600`) temp file at
`std::env::temp_dir()/phantom_seccomp_<pid>_<ts_nanos>_<seq>.bpf`, which is read and
removed on drop by `TempFileGuard`.

Landlock rules are reduced to `(path, access_mask)` pairs; callers apply them with
`landlock-rs`. Cgroup policies are validated (`cpu_quota` finite and `>= 0.0`) and
returned as `None` when all fields are unset; callers apply them with `cgroups-rs`.

## What it does not do

- **No BPF-LSM programs.** The DSL does not emit eBPF objects. (`bpf-lsm-rs`/Aya is
  optional and not linked into `phantom-cli`; `bpf-lsm-zig` is a separate optional
  standalone Zig/C helper.)
- **No WASM policy.**
- **No AOT cache.** Compilation happens per call; there is no on-disk artifact.
- **No dependency resolution or optimizer.** Rules are added in the order given.

## Where it is used

`security-rs` applies a `SecurityPolicy` as a unit, while the CLI resolves profiles to
a seccomp profile name directly (`engine/sandbox.rs::seccomp_profile_for`) without going
through the DSL.
