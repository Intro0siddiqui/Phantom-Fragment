# Migrating from Docker

Status: current. Last verified against `885a3bb` (2026-12-24 re-check).

This guide covers what actually transfers. Several Docker features have **no equivalent
yet** — they are listed explicitly at the end rather than papered over with a flag that
does not exist.

## What transfers

| Docker | Phantom Fragment | Notes |
|---|---|---|
| Dockerfile | Fragmentfile | the parser accepts a Dockerfile subset, see below |
| `docker build -t x .` | `phantom build -t x .` | multi-stage builds work |
| `docker run image cmd` | `phantom run image cmd` | rootless, no daemon |
| `docker run --rm` | `phantom run` | cold runs are already ephemeral |
| `docker run -e K=V` | `phantom run` with the variable in the environment | no `-e` flag yet |
| `docker run --network host` | `phantom run -n` | `-n` keeps the host network namespace |
| `docker run --network none` | `phantom run` (default) | network namespace with no route |
| `docker run --read-only` | `phantom run -p hardened` | read-only rootfs |
| `docker ps` | `phantom list` | registry-backed, not a live process list |
| `docker rm` | `phantom destroy` | |
| `docker logs` | `phantom logs` | reads `~/.phantom/logs/<name>.log` |
| `docker run -p host:guest` | `phantom run -p host_port:guest_port[/tcp\|/udp]` | TCP/UDP proxy into the fragment netns |
| `docker run -v src:dst` | `phantom run -v src:dst[:ro\|:rw]` | bind mounts and named volumes (not with `--warm`/`--zygote`) |
| `docker run -d` / `docker attach` | `phantom session create --detach` / `phantom session attach` | detached named sessions with 64 KiB pty replay |
| `docker exec` | session exec (SessionExec sibling fork) | exec into a running *session*; no top-level `phantom exec` |
| `--restart` / healthchecks | profile/`[services.*]` `healthcheck` + `restart` policy | `No`/`OnFailure`/`Always` with backoff, enforced in the session loop; image `HEALTHCHECK` instructions are not read |

## What does not transfer

| Docker | Status here |
|---|---|
| `docker pull` | no `pull` subcommand; `phantom run` pulls on demand (`--no-pull` to disable) |
| `docker compose` | no YAML compose `up`/`down`; `[services.*]` in `phantom.toml` validates specs + `depends_on` ordering only |
| `docker commit` | no commit |
| `docker save` / `load` | no image export/import |
| `--privileged`, `--cap-add` | no capability *addition*; the runtime only drops |
| custom networks / DNS discovery | no bridge/ipvlan/macvlan lifecycle, no container-to-container name resolution |
| GPU/device passthrough (`--gpus`, `--device`) | not supported |

## Dockerfile → Fragmentfile

The migrate tool converts and can rewrite layers:

```bash
phantom migrate analyze Dockerfile
phantom migrate docker Dockerfile --output Fragmentfile --optimize
phantom migrate docker Dockerfile --compat
```

`--optimize` merges adjacent `RUN` lines and appends cache cleanup. `--compat` keeps the
file byte-identical in behaviour to the Docker original.

The parser is a subset. Supported instructions: `FROM`, `RUN`, `COPY`, `ADD`, `WORKDIR`,
`ENV`, `ARG`, `CMD`, `ENTRYPOINT`, `EXPOSE` (parsed and recorded, not published), `USER`,
`LABEL`, `VOLUME` (recorded, not mounted). Multi-stage `COPY --from=` works.

If the parser rejects an instruction it fails the build rather than skipping it.

## Building

```bash
phantom build -t myapp:latest .
```

`phantom build` is the only path that records `ENTRYPOINT`/`CMD`/`USER` for later runs
(in `phantom-config.json` inside the rootfs). Images pulled from a registry do not carry
that metadata yet, so `phantom run <pulled-image>` requires an explicit command.

## From a running container

```bash
docker export my-container > container.tar
mkdir rootfs && tar -xf container.tar -C rootfs
```

There is no `--rootfs` flag. To run that tree you currently have to register it as an
image, which is not implemented either. Exporting a running container is therefore a dead
end today; rebuild from the Dockerfile instead.

## Compose

No `up`/`down` equivalent. `[services.*]` in `phantom.toml` declares image, command,
profile, volumes, ports and healthcheck/restart per service, with validation and
`depends_on` startup ordering — but no command brings services up, there is no YAML
compose-file compatibility, and no DNS-based service discovery between fragments.
Translate a Compose file by hand into `[services.*]` entries or separate
`phantom run` invocations plus profile definitions.

## Benchmarks

Measure it yourself:

```bash
time docker run --rm alpine true
time phantom run alpine true
```

On the development machine (2026-12-23, release): `phantom run alpine true` median
~9–11 ms; rootless podman `run --rm alpine true` median ~390 ms with a cached image.
Pulled-image cold starts are dominated by registry auth/manifest round trips on both
sides. Any "N× faster" figure depends on cache state; see `README.md` for the
measured table with sample sizes.
