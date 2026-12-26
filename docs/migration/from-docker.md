# Migrating from Docker

Status: verified against `24ad3795`.

This guide covers what actually transfers. Several Docker features have **no equivalent yet** — they are listed explicitly below rather than papered over with nonexistent flags.

## What Transfers

| Docker | Phantom Fragment | Notes |
|---|---|---|
| Dockerfile | Fragmentfile | accepts a Dockerfile subset (see below) |
| `docker build -t x .` | `phantom build -t x .` | multi-stage builds work; native namespace sandbox (no `bwrap`) |
| `docker pull image` | `phantom pull image [--verify] [-f/--force]` | pre-populates local rootfs cache (`phantom run` also auto-pulls) |
| `docker run image cmd` | `phantom run image cmd` | rootless, no daemon, native Linux sandbox |
| `docker run --rm` | `phantom run` | cold runs are already ephemeral |
| `docker run -e K=V` | pass via process environment | no `-e` flag yet |
| `docker run --network host` | `phantom run -n` | `-n` / `--network` keeps the host network namespace |
| `docker run --network none` | `phantom run` (default) | new network namespace with no route |
| `docker run --read-only` | `phantom run --profile hardened` | read-only rootfs, no network, tighter seccomp |
| `docker run -m / --cpus / --pids-limit` | `phantom run --memory <mib> --cpus <n> --pids-limit <n>` | cgroup v2 limits (`0` disables a cap) |
| `docker run -p host:guest` | `phantom run -p host_port:guest_port[/tcp\|/udp]` | TCP/UDP proxy into the fragment netns |
| `docker run -v src:dst` | `phantom run -v src:dst[:ro\|:rw]` / `phantom session create -v ...` | bind mounts and named volumes on cold runs, sessions, and `phantom services` (not with `run --warm`) |
| `docker run --device /dev/...` | `phantom run --device /dev/src[:/dev/dst][:rwm]` | safe host char/block device passthrough on cold runs (fails closed with `--warm`) |
| `docker run --gpus all` | `phantom run --gpus all` / `device=0` / `nvidia.com/gpu=all` | CDI spec resolution (`/etc/cdi`, `/var/run/cdi`) with `/dev/dri` fallback for `all` (fails closed with `--warm`) |
| `docker run --cap-add CAP` | `phantom run --cap-add CAP` / `phantom session create --cap-add CAP` / `cap_add = [...]` | rootless-safe allowlist only; rejects `ALL`, unknown names, and host-dangerous caps (`CAP_SYS_ADMIN`, `CAP_SYS_MODULE`, `CAP_SYS_RAWIO`, `CAP_SYS_BOOT`, `CAP_SYS_TIME`, `CAP_BPF`, `CAP_PERFMON`, `CAP_MAC_ADMIN`, `CAP_MAC_OVERRIDE`, `CAP_SYSLOG`). Preserves `NO_NEW_PRIVS`, Seccomp, and Landlock |
| `docker ps` | `phantom list` | registry-backed, not a live process list |
| `docker rm` | `phantom destroy` | removes registry entry |
| `docker logs` | `phantom logs` | reads `~/.phantom/logs/<name>.log` |
| `docker run -d` / `docker attach` | `phantom session create --detach` / `phantom session attach` | detached named sessions with 64 KiB PTY replay |
| `docker exec` | session exec | exec into a running *session*; no top-level `phantom exec` |
| `--restart` / healthchecks | `phantom session create --restart <no\|on-failure\|always>` | exponential backoff (1s–30s, 5-attempt cap, 60s healthy reset); image `HEALTHCHECK` instructions are not read |


## What Does Not Transfer

| Docker | Status here |
|---|---|
| `docker compose` | native format is TOML (`phantom services up\|down\|status\|validate`); convert YAML with `phantom migrate compose docker-compose.yml -o phantom.toml` (`--features migrate`) |
| `docker commit` | no commit |
| `docker save` / `load` | no image export/import |
| `--privileged`, `--cap-add ALL`, host-dangerous caps | rejected fail-closed; only rootless-safe capabilities can be retained |
| custom networks / DNS discovery | no bridge/ipvlan/macvlan lifecycle, no container-to-container name resolution |

## Dockerfile → Fragmentfile

Build with `--features migrate` (or `--features full`) to enable `phantom migrate`:

```bash
phantom migrate analyze Dockerfile
phantom migrate docker Dockerfile --output Fragmentfile --optimize
phantom migrate docker Dockerfile --compat
```

`--optimize` merges adjacent `RUN` lines and appends cache cleanup. `--compat` preserves strict Docker-compatible behavior.

Supported instructions: `FROM`, `RUN`, `COPY`, `ADD`, `WORKDIR`, `ENV`, `ARG`, `CMD`, `ENTRYPOINT`, `EXPOSE` (parsed and recorded, not published), `USER`, `LABEL`, `VOLUME` (recorded, not mounted). Multi-stage `COPY --from=` works. Unknown instructions fail the build rather than being skipped.

## Building

```bash
phantom build -t myapp:latest .
```

`phantom build` is the only path that records `ENTRYPOINT`/`CMD`/`USER` for later runs (in `phantom-config.json` inside the rootfs). Images pulled from a registry do not carry that metadata yet, so `phantom run <pulled-image>` requires an explicit command.

## Compose

Phantom uses **TOML** (`phantom.toml` with `[services.*]`) rather than YAML as its native multi-service format. Convert an existing Compose file with `--features migrate`:

```bash
phantom migrate compose docker-compose.yml -o phantom.toml
phantom services validate -f phantom.toml
phantom services up -f phantom.toml
phantom services status -f phantom.toml
phantom services down -f phantom.toml
```

`phantom services up` launches each service in `depends_on` topological order as a detached warm session with its configured `env`, `healthcheck`, and `restart` policy (rolling back on failure), and `down` tears them down in reverse order. Warm-session services mount per-service `volumes` (persisted across automatic restarts) and currently fail closed on per-service `ports` (use `phantom run -p` for port publishing); there is no custom bridge/DNS service discovery between fragments yet.

## Benchmarks

Measure it yourself:

```bash
time docker run --rm alpine true
time phantom run alpine true
```

On the development host (2026-12-23, release, cached `alpine`, n=40 median): `phantom run alpine true` measured **~9–11 ms** vs **~366 ms** for a single rootless Podman run. Pulled-image cold starts are dominated by registry auth/manifest round trips on both sides. See [`README.md`](../../README.md) for the full measured table.
