# Phantom Fragment

A low-latency, rootless Linux container runtime written in **Rust** (with **Zig** for low-level process/memory components) and layered kernel sandboxing — no long-running daemon for cold runs, and zero `bwrap`, `proot`, or `fuse-overlayfs` dependencies.

## Highlights

- **Measured Startup**: **0.82 ms** `--version` startup; **~9–11 ms** cold container start (cached `alpine`, command `true`, median of 40) vs **~366 ms** for a single rootless Podman run on the same host.
- **Small Footprint**: **8.03 MiB** default stripped release binary (**8.48 MiB** with `--features docker-api`; `opt-level = 3` on `phantom`, `opt-level = "z"` on deps, `lto = "fat"`, `strip = "symbols"`, `rustls`, zero OpenSSL, zero `regex`, zero `aya`), **0 MB** daemon RSS for cold runs, and ~5 flat threads for the unified `epoll` supervisor.
- **Layered Security**: Native Linux namespaces + `pivot_root`/`chroot` + **Seccomp** + **Landlock** + **Cgroups v2** + capability dropping. Rootless by default.
- **Optional Zig/C eBPF-LSM Helper**: Standalone, zero-`libbpf`/zero-`vmlinux.h` helper in [`src/security/bpf-lsm/bpf-lsm-zig/`](src/security/bpf-lsm/bpf-lsm-zig/README.md) (requires `CAP_BPF` + `CAP_SYS_ADMIN` / root).

## Benchmarks

*Host: Intel Core Ultra 5 225H (14 threads), Linux 7.3.0, release build, cached `alpine`, command `true`, n=40 median unless noted.*

| Metric | Phantom Fragment | Notes |
|---|---|---|
| `--version` startup | **0.82 ms** | Fast path skips logger, clap tree, config, and Tokio |
| Cold start | **~9–11 ms** (2026-12-23; samples 9.2/9.8/10.8 ms) | Native overlayfs + namespaces + Seccomp + Landlock + caps; single rootless Podman run measured **~366 ms** |
| Warm start | **~6.4–7.1 ms** (measured) | Fork+exec from single-use pre-sandboxed mother via socket (replenished asynchronously); 16-way burst ~21–33 ms (cold burst ~20 ms) |
| Overlay mount+umount | **0.17 ms** tmpfs upper / **0.11 ms** disk upper | 100 iters in user+mount namespace |
| Default binary size | **8.03 MiB** | Stripped release (`opt-level = 3` on `phantom`, `opt-level = "z"` on deps, `strip = "symbols"`, `rustls`, no OpenSSL, no `regex`, no `aya`; **8.48 MiB** with `--features docker-api`) |
| Daemon RSS | **0 MB** cold / **~16 MB RSS (~7.5 MB PSS)** idle warm pool | Listener + supervisor + mother, 1 slot |

Peer runtimes, same host (2026-12-24, n=40 medians, `true` on cached `alpine`):

| Path | Median | Notes |
|---|---|---|
| `kern box --net none` | ~6.4–7.8 ms | rootfs direct; seccomp allowlist on |
| Phantom warm (pool of 1) | ~6.4 ms | mother fork+exec via daemon socket |
| Phantom cold | ~9.0 ms | Landlock + seccomp + caps + overlay upper |
| `kern run alpine` | ~11.5 ms (p90 ~31 ms) | image path; spike-prone |

## Build & Feature Flags

**Requirements**: **Rust 1.99.1** (pinned in `rust-toolchain.toml`), **Zig 0.16+** (core memory/pre-fork libs; standalone `bpf-lsm-zig` uses Zig `0.17.1`), and `libseccomp` headers (`libseccomp-dev` + `pkg-config` on Debian/Ubuntu, or `libseccomp-devel` + `pkgconf` on Fedora/RHEL).

```bash
git clone https://github.com/Intro0siddiqui/Phantom-Fragment.git
cd Phantom-Fragment

# Default minimal build (8.03 MiB stripped): core runtime, build, run, warm, session
cargo build --release

# All optional CLI tools (debug + migrate + scanner)
cargo build --release --features full

# Individual opt-in features:
cargo build --release --features debug    # enables `phantom debug`
cargo build --release --features migrate  # enables `phantom migrate`
cargo build --release --features scanner  # enables `phantom security scan|list-vulns|update-db`
cargo build --release --features wasm       # enables Wasmtime/WASI execution
cargo build --release --features docker-api # enables `phantom api` & `phantom system dial-stdio`
```

| Feature | Default | Enables |
|---|---|---|
| `default = []` | yes | Core runtime, `build`, `run`, `warm`, `session`, `security audit`, `explain`, etc. |
| `debug` | no | `phantom debug` (`phantom-debug`) |
| `migrate` | no | `phantom migrate` (`phantom-migrate`) |
| `scanner` | no | `phantom security scan`, `list-vulns`, `update-db` (`security-scanner`) |
| `full` | no | `debug`, `migrate`, `scanner` |
| `wasm` | no | Wasmtime/WASI execution (`execution-rs/wasm`) |
| `docker-api` | no | `phantom api` & `phantom system dial-stdio` (Docker Engine API `1.45`, min `1.41`; `hyper` + `http`) |

## Quick Start

### Install

```bash
# Pre-built or source install via install.sh (system-wide)
curl -fsSL https://raw.githubusercontent.com/Intro0siddiqui/Phantom-Fragment/main/install.sh | sudo bash

# User-only install (no sudo)
curl -fsSL https://raw.githubusercontent.com/Intro0siddiqui/Phantom-Fragment/main/install.sh | bash -s -- --install-dir "$HOME/bin"
```

### Usage Examples

```bash
# Run a command in an isolated fragment (auto-pulls if missing)
phantom run alpine echo "Hello from Phantom!"

# Interactive shell with the default sandbox profile
phantom run --profile sandbox ubuntu bash

# Hardened mode (read-only rootfs, no network, tighter seccomp/limits)
phantom run --profile hardened alpine uname -a

# Limit cgroup v2 resources (0 disables a cap)
phantom run --memory 256 --cpus 1 --pids-limit 64 alpine sh

# Bind mount a volume and publish a port
phantom run --volume ./data:/data:rw --network --publish 8080:80/tcp alpine sh

# Warm pool & supervised detached session with auto-restart
phantom warm create alpine 2
phantom run --warm alpine true
phantom session create alpine --name worker --detach --restart on-failure -- sh -c 'sleep 60'

# Search Docker Hub & build from a Fragmentfile
phantom search ubuntu
phantom build -t my-image:latest .

# Version, health, metrics, and security model
phantom --version     # phantom 3.1.0
phantom health
phantom metrics show
phantom explain
```

### Configuration

`phantom` reads `$PHANTOM_CONFIG` (if set), `~/.phantom/config.toml`, or `/etc/phantom/config.toml`, merging user settings into built-in profiles (`sandbox`, `hardened`, `wasm`). See [`docs/CONFIGURATION_GUIDE.md`](docs/CONFIGURATION_GUIDE.md) for all valid keys.

```toml
# ~/.phantom/config.toml
[security]
memory_limit_mb = 512
pids_limit = 256

[profiles.vault]
isolation = "hardened"
network = false
file_write = false
memory_mb = 256
cpu_count = 1
pids_limit = 64
```

### Init-System Service Generation (`phantom services` / `phantom service`)

Generate supervisor unit/script files for a `phantom.toml` stack (`phantom services` has the visible alias `service`):

```bash
# Print to stdout (defaults to -f phantom.toml, --phantom-bin phantom, --stop-timeout 10)
phantom service generate --init runit -f phantom.toml
phantom service generate --init openrc -f phantom.toml
phantom service generate --init systemd -f phantom.toml

# Write executable scripts / unit file to a directory with custom project prefix & binary path
phantom service generate --init systemd -f ./phantom.toml -p myapp -o ./units --phantom-bin /usr/local/bin/phantom --stop-timeout 15
```

Generated outputs (named after `phantom-<project>`):
- `runit`: `phantom-<project>/run`, `phantom-<project>/check` (`services status --check`), `phantom-<project>/log/run` (`svlogd -tt /var/log/phantom-<project>`) — mode `0755`
- `openrc`: `phantom-<project>` (`#!/sbin/openrc-run`, `supervisor=supervise-daemon`, `checkconfig()` calls `services validate`) — mode `0755`
- `systemd`: `phantom-<project>.service` (`Type=simple`, `ExecStart=... --foreground --supervised`, `ExecStop=... services down`, `TimeoutStopSec=<stop_timeout + 5>`) — mode `0644`

### Optional Docker-Compatible API (`--features docker-api`)

Daemonless HTTP/1.1 router (`Api-Version: 1.45`, `MinAPIVersion: 1.41`, optional `/vX.YY` path prefix) over two transports:

```bash
# Build with the optional feature (not included in --features full)
cargo build --release --features docker-api

# Over stdin/stdout (zero socket, zero daemon)
phantom api --stdio

# For remote DOCKER_HOST=ssh://user@host clients
phantom system dial-stdio

# Over a mode-0600 Unix domain socket (auto-exits to 0 MB RSS after idle timeout; 0 = never exit)
phantom api --socket /tmp/phantom.sock --idle-timeout 5
```

Wired endpoints (`src/cli/phantom-cli/src/commands/api.rs`):
- **Metadata**: `GET /_ping`, `GET /version`, `GET /info`, `GET /events` (128-event ring buffer + live broadcast streaming, optional `since`/`until`)
- **Images**: `GET /images/json`, `POST /images/create` (`fromImage`, optional `tag`), `GET /images/{name}/json`, `DELETE /images/{name}`
- **Containers**: `GET /containers/json` (`all=1`), `POST /containers/create` (`name`, `HostConfig.Binds`, `HostConfig.PortBindings`), `GET /containers/{id}/json`, `POST /containers/{id}/start`, `POST /containers/{id}/stop`, `POST /containers/{id}/kill`, `POST /containers/{id}/restart`, `POST /containers/{id}/pause`, `POST /containers/{id}/unpause`, `POST /containers/{id}/rename?name=<new>`, `GET /containers/{id}/logs` (`stdout`, `stderr`, `timestamps`, `tail`, `follow=1`), `POST /containers/{id}/wait` (blocks until exit), `DELETE /containers/{id}` (`force=1`)
- **Volumes**: `GET /volumes`, `POST /volumes/create`, `GET /volumes/{name}`, `DELETE /volumes/{name}` (`force=1`)
- **Networks**: `GET /networks`, `POST /networks/create`, `GET /networks/{id}`, `DELETE /networks/{id}`
- **Exec**: `POST /containers/{id}/exec`, `GET /exec/{id}/json`, `POST /exec/{id}/start` (headless streaming over session socket; `Detach: true` supported)

## Feature Status

- **Working**: OCI image pull/run, rootless native sandbox (namespaces, `pivot_root`/`chroot`, Seccomp, Landlock, capabilities), cgroup v2 resource limits (`--memory`, `--cpus`, `--pids-limit`), Fragmentfile builds, volumes (`-v/--volume`), port publishing (`--publish`), NUMA/CPU affinity, **Warm Pools** (`phantom warm` — single-use replenished mothers with per-run overlay isolation; falls back to cold start if all slots are replenishing), **Sessions** (`phantom session` — named sessions with 64 KiB PTY replay, cgroup v2 `pause`/`unpause`, and automatic restart supervision with exponential backoff), opt-in WASM (`--features wasm`), optional standalone Zig/C eBPF-LSM helper.
- **Partial**:
  - **Checkpoint/Restore** (`phantom session checkpoint` / `restore`): rootless zero-CRIU checkpoint/restore (`src/core/checkpoint-rs`) currently supports Linux x86_64 (kernel 5.6+) only.
- **Working (Services & Compose Migration)**: TOML-native **`phantom services up|down|status|validate`** (launches `[services.*]` in `depends_on` topological order as supervised sessions with env, healthchecks, and `--restart`, tearing down in reverse order) and **`phantom migrate compose docker-compose.yml -o phantom.toml`** (`--features migrate`).
- **Not Implemented**: Direct YAML Compose execution (migrate to `phantom.toml` instead), custom host bridge networking (stack IPAM + `*.phantom.local` UDP DNS exist), and image-less semi-mother warm pools.

## Documentation

- [CLI Reference](docs/usage/cli-reference.md) — Commands, flags, feature-gated subcommands, exit codes
- [Configuration Guide](docs/CONFIGURATION_GUIDE.md) — Profiles, `[security]`, and `[services.*]` schema
- [Migrating from Docker](docs/migration/from-docker.md) — What transfers and what does not
- [Architecture Overview](docs/architecture/overview.md) — System design and execution model
- [Native Executor](docs/architecture/components/native-executor.md) — Isolation stack details
- [Warm Exec v2](docs/architecture/components/warm-exec-v2.md) — Warm pool architecture
- [Checkpoint & Restore v1](docs/architecture/components/checkpoint-restore-v1.md) — Rootless zero-CRIU bundles
- [Zig eBPF-LSM Helper](src/security/bpf-lsm/bpf-lsm-zig/README.md) — Standalone `phantom-bpf-helper`

## License

Licensed under **GPL-2.0-or-later**. See [`LICENSE`](LICENSE).
