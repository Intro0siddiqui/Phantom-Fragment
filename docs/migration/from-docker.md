# Migrating from Docker

Status: verified against `24ad3795`.

This guide covers what actually transfers. Several Docker features have **no equivalent yet** — they are listed explicitly below rather than papered over with nonexistent flags.

## What Transfers

| Docker | Phantom Fragment | Notes |
|---|---|---|
| Dockerfile | Fragmentfile | accepts a Dockerfile subset (see below) |
| `docker build -t x .` | `phantom build -t x .` | multi-stage builds work; native namespace sandbox (no `bwrap`) |
| `docker run image cmd` | `phantom run image cmd` | rootless, no daemon, native Linux sandbox |
| `docker run --rm` | `phantom run` | cold runs are already ephemeral |
| `docker run -e K=V` | pass via process environment | no `-e` flag yet |
| `docker run --network host` | `phantom run -n` | `-n` / `--network` keeps the host network namespace |
| `docker run --network none` | `phantom run` (default) | new network namespace with no route |
| `docker run --read-only` | `phantom run --profile hardened` | read-only rootfs, no network, tighter seccomp |
| `docker run -m / --cpus / --pids-limit` | `phantom run --memory <mib> --cpus <n> --pids-limit <n>` | cgroup v2 limits (`0` disables a cap) |
| `docker run -p host:guest` | `phantom run --publish host_port:guest_port[/tcp\|/udp]` | TCP/UDP proxy into the fragment netns\* |
| `docker run -v src:dst` | `phantom run --volume src:dst[:ro\|:rw]` | bind mounts and named volumes (not with `--warm`/`--zygote`) |
| `docker ps` | `phantom list` | registry-backed, not a live process list |
| `docker rm` | `phantom destroy` | removes registry entry |
| `docker logs` | `phantom logs` | reads `~/.phantom/logs/<name>.log` |
| `docker run -d` / `docker attach` | `phantom session create --detach` / `phantom session attach` | detached named sessions with 64 KiB PTY replay |
| `docker exec` | session exec | exec into a running *session*; no top-level `phantom exec` |
| `--restart` / healthchecks | profile/`[services.*]` `healthcheck` + `restart` policy | `no`/`on-failure`/`always` with backoff in the session loop; image `HEALTHCHECK` instructions are not read |

\* *Short-flag note*: In `run.rs` at `24ad3795`, both `--publish` and `--profile` declare `-p`. Prefer the long flags `--publish` and `--profile`.

## What Does Not Transfer

| Docker | Status here |
|---|---|
| `docker pull` | no `pull` subcommand; `phantom run` pulls on demand (`--no-pull` to disable) |
| `docker compose` | no YAML compose `up`/`down`; `[services.*]` validates specs + `depends_on` ordering only |
| `docker commit` | no commit |
| `docker save` / `load` | no image export/import |
| `--privileged`, `--cap-add` | no capability *addition*; the runtime only drops |
| custom networks / DNS discovery | no bridge/ipvlan/macvlan lifecycle, no container-to-container name resolution |
| GPU/device passthrough (`--gpus`, `--device`) | not supported |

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

No `up`/`down` equivalent. `[services.*]` in TOML config declares `image`, `command`, `network`, `profile`, `volumes`, `ports`, `env`, `healthcheck`, `restart`, and `depends_on`, with validation and topological ordering — but no command brings services up, there is no YAML compose-file compatibility, and there is no DNS-based service discovery between fragments. Translate a Compose file into separate `phantom run` invocations plus profiles.

## Benchmarks

Measure it yourself:

```bash
time docker run --rm alpine true
time phantom run alpine true
```

On the development host (2026-12-23, release, cached `alpine`, n=40 median): `phantom run alpine true` measured **~9–11 ms** vs **~366 ms** for a single rootless Podman run. Pulled-image cold starts are dominated by registry auth/manifest round trips on both sides. See [`README.md`](../../README.md) for the full measured table.
