# Phantom Fragment

A low-latency, rootless container runtime with measured cold starts and layered kernel sandboxing.

## 🚀 Project Overview

**Phantom Fragment** is a specialized execution engine designed to bridge the gap between native process performance and container isolation. It is written primarily in **Rust**, with **Zig** used for low-level process and memory components, and it avoids a long-running daemon for normal cold execution.

### Core Value Proposition:
- **Measured Performance**: ~10 ms cold start on this host (release build, `alpine` cached, median of 40; samples 9.2/9.8/10.8 ms), versus ~366 ms for a single rootless podman run on this host.
- **Small Footprint**: ~8 MB stripped release binary (7.9 MiB default; ~22 MB / 21.6 MiB with opt-in `--features wasm`), dynamically linked against glibc, OpenSSL and libseccomp; no daemon memory when no warm daemon is running.
- **Layered Security**: The native cold engine and the warm path both apply seccomp, Landlock and capability dropping; only the warm path adds cgroups v2. The bubblewrap fallback applies namespace isolation only and is never used for a profile that requires confinement. BPF-LSM is optional, requires root, and is not attached to image fragments yet.
- **Rootless by Design**: Normal execution uses user namespaces and a native sandbox, with `bubblewrap` as a fallback, without elevated privileges.

## 📊 Actual Performance (Verified)

*System: Intel Core Ultra 5 225H (14 threads), Linux 7.3.0, release build, `alpine` cached, command `true`, 40 samples, median*

> ⚠️ **BETA WARNING: Warm Start Feature**
>
> Warm start is **beta/experimental** and not production-ready:
> - stdin/stdout/stderr work; interactive runs get a client-owned pty (raw mode, window resize).
> - Sandbox setup is applied once, when the pool is created; a request only forks and execs.
> - A fragment serves one command at a time, and it may fall back to cold start if no slot is free.
> - Every fragment writes through its own overlay upper: cold runs use a per-run upper (`--upper-size`, default 512 MiB); sessions get their own on-disk layer; the image is never modified.

| Metric | Phantom Fragment | Podman (rootless) | Notes |
|--------|------------------|-------------------|-------|
| **Cold Start** | **~9–11 ms (measured, this host, 2026-12-23)** | ~366 ms (single run, measured) | Kernel overlayfs native engine; a cold run with the fuse-overlayfs `--overlay` path measures ~24 ms |
| **Warm Start (Beta/Experimental)** | **~6.4–7.1 ms (measured)** | — | Modestly faster than cold per run; burst wall is still dominated by cold fallbacks (see below) |
| **Overlay Mount+Umount** | **0.17 ms tmpfs upper / 0.11 ms disk upper (measured)** | — | Per-fragment overlay upper, this host, 100 iters in user+mount ns |
| **Binary Size** | **~8 MB default (~22 MB with `--features wasm`)** | — | Stripped release (`7.9 MiB` default / `21.6 MiB` WASM); dynamically linked: glibc, OpenSSL, libseccomp |
| **Daemon RSS** | **0 MB cold / ~16 MB RSS (~7.5 MB PSS) per idle warm pool** | — | Listener + supervisor + mother, 1 slot, measured |

Docker was not measured on this machine; podman is the measured comparison. Numbers move
with image cache state, so treat the ratios as the signal, not the milliseconds.

**Peer runtimes, same host, same session (2026-12-24, n=40 medians, `true` on the
cached alpine rootfs).** Podman is a full lifecycle stack, so the tighter peers are
daemonless direct executors — bubblewrap (namespaces only) and kern 0.63.7 (daemonless
rootless Rust runtime; static-pie musl, 7.6 MB):

| Path | Median | Notes |
|---|---|---|
| `bwrap` direct | ~5.1 ms | namespaces + mounts; no seccomp/Landlock/caps |
| `kern box --net none` | ~6.4–7.8 ms | rootfs direct; seccomp allowlist on |
| Phantom warm (pool of 1) | ~6.4 ms | mother fork+exec via daemon socket |
| Phantom cold | ~9.0 ms | Landlock + seccomp + caps + overlay upper |
| `kern run alpine` | ~11.5 ms (p90 ~31 ms) | image path; spike-prone |

Burst-16 wall is parity across all of them (~20–24 ms). Phantom's full security stack
over bare `bwrap` namespace setup costs ~4 ms; against kern our image-run path is
comparable, and warm ties kern's direct box. Kern pull of alpine measured ~5.9 s on
this host — the same first-connection registry penalty Phantom pays.

Warm is modestly faster than cold per run (~7.1 ms vs ~9–11 ms), but process startup still
dominates both, and the warm path pays two extra process hops and a socket round trip instead
of the sandbox setup cold performs. Measured burst on this host (2026-12-23): 16 concurrent
`true` take ~20 ms wall cold and ~21–33 ms on a one-slot warm pool (samples 20/20 cold,
33/21 warm pool 1); the wall is dominated by cold fallbacks of the extra slots, so it does not
improve with pool size. Warm's one-time costs are `warm create` ~29 ms (single wall
measurement) and a self-heal after a killed slot (unmeasured on this host). Treat warm as a
feature that moves where the setup latency is paid.

## 🛠️ System Architecture

Phantom Fragment utilizes a tiered isolation model, selecting the optimal execution path based on the workload's risk profile:

1. **Pre-fork Spawn Pool (Zig)**: An experimental pool of idle processes that forks per request (`--zygote`). It is **not** a sandbox and **not** the resume feature: nothing is frozen, compressed or restored, and it cannot apply seccomp or Landlock; when a security policy is requested, `--zygote` silently falls back to normal execution.
2. **Adaptive Execution (Rust)**: Orchestrates namespaces, cgroups v2, and hardware isolation (NUMA/CPU affinity).
3. **Kernel Sentry (eBPF)**: Optional BPF-LSM hooks (kernel 5.7+ and `CAP_SYS_ADMIN`/root required) add kernel-boundary checks; without them the runtime applies no BPF-LSM policy.
4. **Filesystem Sandbox (Landlock)**: Fine-grained, path-based access control that follows the process even across namespace boundaries.

## ✅ Working Features

- **OCI Compatibility**: Full support for pulling and executing standard images (Alpine, Ubuntu, etc.) from Docker Hub.
- **Rootless Execution**: Uses user namespaces and a native cold engine, with `bubblewrap` as a classified fallback, for non-privileged operation.
- **Security Stack**: Seccomp, Landlock and capability dropping on both the native cold path and the warm path, with graceful degradation for older kernels. The `bubblewrap` fallback applies namespace isolation only.
- **Hardware Isolation**: Native NUMA node binding and CPU affinity management.
- **WASM Support (Opt-in)**: Native WebAssembly execution mode using Wasmtime/WASI, enabled at build time with `--features wasm` (off by default to keep the release binary at ~9 MB).
- **Volumes, Port Publishing & Healthchecks (Beta)**: `-v/--volume src:dst[:ro|:rw]` bind mounts and named volumes, `-p/--publish host_port:guest_port[/tcp|/udp]` forwarding, and healthcheck + restart policies (`No`/`OnFailure`/`Always` with backoff) from profile/`[services.*]` config, enforced in the session loop. `--volume` is not supported with `--warm` or `--zygote`.

## 🚧 Beta / Partial Features

- **Warm Fragments (Beta)**: Pre-sandboxed mother fragment per pool, forked and exec'd per request, with caller stdio passed over the socket and Ctrl+C relayed to the command. The pool shares one upper layer per image; the image itself is never modified. Multi-session concurrency supported per daemon, bounded by `max_sessions` (default 16, set at `warm create`); each session runs a live mother process (~10 MB RSS; ~17 MB including its shell), so 16 sessions is not free. May fall back to cold start.
- **Fragment Sessions (Beta / Partial)**: Named sandboxed fragment sessions (`phantom session create|list|attach|pause|unpause|kill|checkpoint|restore|compact`). Rung 1 (live execution + `attach` with 64 KiB pty replay), Rung 1.5 (`pause`/`unpause` via cgroups v2 `cgroup.freeze`), and Rung 2 checkpoint/restore are implemented. Sessions are isolated: each has its own on-disk layer (`~/.phantom/layers/session-<name>/upper`), removed on `session kill` or when the command exits. Checkpoint bundles (`~/.phantom/checkpoints/<name>/`) snapshot the process tree, memory, FDs (incl. `TCP_REPAIR` sockets) and the session upper layer, so a checkpointed session survives daemon death and host reboot; a bundle is trusted input — it carries the fragment's seccomp/Landlock state and is only restored into a re-confined sandbox. Checkpoint/restore is rootless and zero-CRIU (`src/core/checkpoint-rs`), Linux x86_64, kernel 5.6+ (`pidfd_getfd`); restore latency is unmeasured on this host. See `docs/architecture/components/checkpoint-restore-v1.md`.
- **Pre-fork Spawn Pool (Beta)**: `phantom run --zygote` uses a pre-forked pool, but it cannot apply seccomp or Landlock and silently falls back to normal execution when a security policy is requested. This is a spawn accelerator with a historical name; it has nothing to do with saving or resuming a fragment.
- **BPF-LSM (Partial)**: Optional and requires kernel 5.7+ plus `CAP_SYS_ADMIN` (root); it degrades to no BPF-LSM enforcement otherwise. The unified privilege prompt can re-run the CLI under `sudo`, preserving `HOME` so the elevated run still sees the user's images, pools and config; the password is read by `sudo`, never by phantom.

## ❌ Not Implemented

- **Compose orchestration & networking fabric**: `[services.*]` in `phantom.toml` validates specs and computes `depends_on` startup order, but there is no services up/down command, no YAML compose compatibility, and no custom bridge networks or DNS-based service discovery between fragments.
- **Semi-mother warm pools**: every warm pool builds a complete mother for one image; there is no image-less mother with the image applied per request.

## ⚡ Quick Start

### 🚀 One-Line Installation

```bash
# Install latest release system-wide (downloads pre-built binary)
curl -fsSL https://raw.githubusercontent.com/Intro0siddiqui/Phantom-Fragment/main/install.sh | sudo bash

# Or from Codeberg
curl -fsSL https://codeberg.org/Intro0siddiqui/Phantom-Fragment/raw/branch/main/install.sh | sudo bash

# User-only installation (no sudo required)
curl -fsSL https://raw.githubusercontent.com/Intro0siddiqui/Phantom-Fragment/main/install.sh | bash -s -- --install-dir $HOME/bin
```

### 📦 Manual Installation

```bash
# Clone repository
git clone https://github.com/Intro0siddiqui/Phantom-Fragment
cd Phantom-Fragment

# Run installation script (downloads pre-built binary or builds from source)
# System-wide (recommended):
sudo ./install.sh

# User-only:
./install.sh --install-dir $HOME/bin

# Binary is installed globally
phantom --version
```

### 🛠️ Build from Source

Requires **Rust 1.99.1** and **Zig 0.16+**, plus the libseccomp development
headers (`libseccomp-dev` on Debian/Ubuntu, `libseccomp-devel` on Fedora/RHEL).

```bash
git clone https://github.com/Intro0siddiqui/Phantom-Fragment
cd Phantom-Fragment
cargo build --release
# Optional: include Wasmtime/WASI support (~22 MB binary)
# cargo build --release --features wasm

# Binary: target/release/phantom
./target/release/phantom --version
```

### 💡 Usage Examples

```bash
# Run a command in an isolated fragment
phantom run alpine echo "Hello from Phantom!"

# Interactive shell with standard sandboxing
phantom run --profile sandbox ubuntu bash

# Force a specific execution engine (auto = native, falling back to bwrap)
phantom run --engine native alpine uname -a

# Search Docker Hub
phantom search ubuntu

# Build from Fragmentfile
phantom build -t my-image:latest .

# Check version
phantom --version  # Shows: phantom 3.1.0
```

## 🤖 AI Agent Integration

Phantom Fragment ships an agent skill at [`.opencode/skills/phantom/SKILL.md`](.opencode/skills/phantom/SKILL.md): a terse Docker-to-`phantom` command mapping that agents load on demand. There is no separate server binary — agents drive the same CLI you do.

## 📖 Documentation

- [CLI Reference](docs/usage/cli-reference.md) - Complete command guide
- [Architecture Overview](docs/architecture/overview.md) - Deep dive into memory and I/O optimizations
- [Architecture Overview](docs/architecture/overview.md) - Detailed system design

## 📜 License

Distributed under the GNU General Public License v2.0 or later (`GPL-2.0-or-later`). See `LICENSE` for more information.


---

# Installation Guide

## 🏗️ Complete Installation Instructions

This guide provides detailed installation instructions for Phantom Fragment across different platforms and use cases.

## System Requirements

### Minimum Requirements
- **Rust Version**: 1.99.1 (pinned in `rust-toolchain.toml`)
- **Zig Version**: 0.16.0 or later (builds the memory and pre-fork libraries)
- **libseccomp headers**: `libseccomp-dev` (Debian/Ubuntu) or `libseccomp-devel` (Fedora/RHEL)
- **Kernel**: Linux 3.x+ (6.5+ recommended for security features)
- **Memory**: 256MB RAM (2GB recommended)
- **Disk Space**: 100MB free space

### Recommended Setup
- **Linux Kernel**: 6.5+ for Landlock/BPF-LSM support
- **CPU**: x86_64 or ARM64 architecture
- **Memory**: 4GB+ RAM for memory discipline features
- **Storage**: NVMe SSD recommended

### Cross-Platform Support
Phantom Fragment is **Linux-native first**, with experimental support for other platforms:

| Platform | Status | Features Supported |
|----------|--------|-------------------|
| Linux | ✅ Full | All features including Landlock, BPF, namespaces |
| macOS | ⚠️ Partial | Limited security features |
| Windows | 🚧 Experimental | Basic containerization (WSL2 required) |

## Installation Methods

### Method 1: Build from Source (Recommended)

#### Prerequisites

```bash
# Install Rust (if not already installed)
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh

# Verify Rust installation
rustc --version  # Should show 1.99.1
cargo --version

# Install Zig (required for core performance components)
# Phantom Fragment requires Zig 0.16 or newer.
# See: https://ziglang.org/learn/getting-started/#installing-zig

# Install libseccomp development headers (required by seccomp-rs)
# Debian/Ubuntu:
sudo apt-get install -y libseccomp-dev pkg-config
# Fedora/RHEL:
# sudo dnf install -y libseccomp-devel pkgconf
```

#### Build Process

```bash
# Clone the repository
git clone https://github.com/Intro0siddiqui/Phantom-Fragment.git
cd Phantom-Fragment

# Build release binaries (optimized)
cargo build --release

# Binary is now in target/release/phantom
#   (Unified CLI: build, migrate, run, warm, etc.)

# Optional: Install to PATH
sudo cp target/release/phantom /usr/local/bin/
```

### Method 2: Quick Install (Script)

```bash
curl -fsSL https://raw.githubusercontent.com/Intro0siddiqui/Phantom-Fragment/main/installation-scripts/get.sh | bash
```

This automatically handles the build and installation process for the unified binary.

## Configuration Setup

### Basic Configuration

Phantom Fragment uses TOML configuration files:

```bash
# Create configuration directory
mkdir -p ~/.config/phantom-fragment

# Create basic configuration file
cat > ~/.config/phantom-fragment/config.toml << 'EOF'
# Phantom Fragment Configuration

[core]
default_profile = "sandbox"

[security]
enable_landlock = true
enable_seccomp = true

[performance]
buffer_pool_size = 1000

[network]
allow_outbound = false
EOF
```

## Verification

### Basic Functionality Test

```bash
# Test that phantom is installed correctly
phantom --version

# Run a simple command
phantom run alpine echo "Hello from Phantom Fragment!"

# Build a fragment
phantom build -t myapp .
```

### Feature Verification

```bash
# Check system health
phantom health

# View metrics
phantom metrics
```

## Troubleshooting

### Runtime Issues

#### Permission Errors
```bash
# Check if user namespaces are enabled
cat /proc/sys/kernel/unprivileged_userns_clone
# Should be 1 (if not, use 'sudo sysctl -w kernel.unprivileged_userns_clone=1')
```

## Next Steps

1. 🛡️ **[CLI Reference](docs/usage/cli-reference.md)** - Full command guide
2. 🔒 **[Security](docs/architecture/components/native-executor.md)** - What the isolation stack actually applies
3. 🚀 **[Architecture](docs/architecture/overview.md)** - How it works
