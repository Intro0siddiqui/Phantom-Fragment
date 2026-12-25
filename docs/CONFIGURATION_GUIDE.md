# Configuration Guide

Status: verified against `24ad3795` (`src/cli/phantom-cli/src/config.rs`).

The config file defines `[profiles.<name>]`, global `[security]` resource caps, and declarative `[services.<name>]` entries. Unknown keys are **silently ignored** (serde does not set `deny_unknown_fields`).

## File Location

`phantom` checks, in order, and merges the first existing file into the built-in defaults:

1. `$PHANTOM_CONFIG` (if set),
2. `~/.phantom/config.toml`,
3. `/etc/phantom/config.toml`.

Missing files are not an error: built-in profiles are always available. Passing `--config <path>` on `phantom run` loads that file directly via `Config::from_file()`.

There is no project-local `phantom.toml` lookup, and no `~/.config/phantom-fragment/config.toml` lookup.

## Built-in Profiles

| Name | `isolation` | `network` | `file_write` | `memory_mb` | `cpu_count` | `pids_limit` |
|---|---|---|---|---|---|---|
| `sandbox` | `sandbox` | `true` | `true` | `512` | unset | `256` |
| `hardened` | `hardened` | `false` | `false` | `256` | `1` | `64` |
| `wasm` | `wasm` | `false` | `false` | `256` | `1` | `64` |

`direct` is not a config table entry; it is a CLI alias that runs on the host without sandbox policy applied.

## Format

```toml
[security]
memory_limit_mb = 512
cpu_quota = 1.5
pids_limit = 256

[profiles.vault]
isolation = "hardened"
network = false
file_write = false
memory_mb = 256
cpu_count = 1
pids_limit = 64

[profiles.pinned]
isolation = "sandbox"
network = false
file_write = true
cpu_affinity = [0, 1, 2, 3]
numa_node = 0
```

## `[security]` Options

| Key | Type | Default | Meaning |
|---|---|---|---|
| `memory_limit_mb` | int (`u64`) | unset | Global cgroup v2 memory cap in MiB |
| `cpu_quota` | float (`f32`) | unset | Global cgroup v2 CPU quota |
| `pids_limit` | int (`u32`) | unset | Global cgroup v2 max processes/threads |

## `[profiles.<name>]` Options

| Key | Type | Default | Meaning |
|---|---|---|---|
| `isolation` | string | `"sandbox"` | `"sandbox"`, `"hardened"`, `"wasm"`. Any other value is treated as `"sandbox"` |
| `network` | bool | `true` | `false` ⇒ new network namespace with no route |
| `file_write` | bool | `true` | `false` ⇒ read-only rootfs and no Landlock write rule |
| `memory_mb` | int (`usize`) | unset | Memory limit in MiB |
| `cpu_count` | int (`usize`) | unset | CPU count limit |
| `pids_limit` | int (`u32`) | unset | Max processes/threads |
| `cpu_affinity` | list of int (`u32`) | unset | Pins the command to those cores (`sched_setaffinity`) |
| `numa_node` | int (`u32`) | unset | Binds the command to a NUMA node (`mbind`) |
| `seccomp_rules` | list of `{ syscall, action }` | unset | Extra syscall rules layered on the profile's seccomp policy |

## Resource Limit Precedence

`ResourceLimits::resolve()` applies limits in order:

```text
CLI flag (--memory / --cpus / --pids-limit)  >  [security]  >  active [profiles.<name>]
```

Passing `0` on the CLI explicitly disables that cap (`None`). On both the cold native path and warm pools, cgroup v2 limits (`memory.max`, `cpu.max`, `pids.max`) are applied when the host delegates a writable cgroup v2 hierarchy; otherwise a warning is logged and the fragment runs without cgroup caps.

## `[services.<name>]` (`phantom services`)

`phantom services up|down|status|validate` loads `[services.*]` from `-f phantom.toml` (via `Config::from_file()`), validates specs and `depends_on` topological ordering (rejecting cycles, missing dependencies, invalid volume/port specs, and published ports with `network = false`), and launches each service as a detached session with its `env`, `healthcheck`, and `restart` policy. Convert existing Docker Compose YAML files with `phantom migrate compose docker-compose.yml -o phantom.toml` (`--features migrate`). Note that default global discovery (`merge_user_config()`) only merges `profiles` and `security`.

| Key | Type | Default | Meaning |
|---|---|---|---|
| `image` | string | required | Image name (non-empty) |
| `command` | list of string | `[]` | Command and args |
| `network` | bool | `false` | Required `true` when `ports` is non-empty |
| `profile` | string | unset | Optional profile name |
| `volumes` | list of string | `[]` | `src:dst[:ro|:rw]` specs |
| `ports` | list of string | `[]` | `host_port:guest_port[/tcp|/udp]` specs |
| `env` | map of string | `{}` | Environment variables |
| `healthcheck` | table | unset | `{ test = [...], interval_secs = 30, timeout_secs = 5, retries = 3 }` |
| `restart` | string | `"no"` | `"no"`, `"on-failure"`, or `"always"` |
| `depends_on` | list of string | `[]` | Dependency service names |

## Using Profiles

```bash
phantom run --profile vault alpine sh
phantom run --profile hardened alpine sh
phantom profile list
```

A warm pool binds its profile at creation:

```bash
phantom warm create alpine 3 -p hardened
phantom run --warm --profile sandbox alpine true   # hard error, not a downgrade
```
