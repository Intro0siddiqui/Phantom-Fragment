# Phantom Fragment

A low-latency, rootless container runtime with measured cold starts and layered kernel sandboxing.

## 🚀 Project Overview

**Phantom Fragment** is a specialized execution engine designed to bridge the gap between native process performance and container isolation. It is written primarily in **Rust**, with **Zig** used for low-level process and memory components, and it avoids a long-running daemon for normal cold execution.

### Core Value Proposition:
- **Measured Performance**: ~6 ms cold start on this host (release build, `alpine` cached), versus ~224 ms for rootless podman on the earlier host.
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
| **Cold Start** | **5.9 ms (measured, this host)** | 224 ms | Podman not measured on this host |
| **Warm Start (Beta/Experimental)** | **6.1 ms (measured)** | — | Same as cold; see below |
| **Overlay Mount+Umount** | **0.12 ms (measured)** | — | Per-fragment overlay upper, this host |
| **Binary Size** | **~8 MB default (~22 MB with `--features wasm`)** | — | Stripped release (`7.9 MiB` default / `21.6 MiB` WASM); dynamically linked: glibc, OpenSSL, libseccomp |
| **Daemon RSS** | **0 MB cold / ~16 MB RSS (~7.5 MB PSS) per idle warm pool** | — | Listener + supervisor + mother, 1 slot, measured |

Docker was not measured on this machine; podman is the measured comparison. Numbers move
with image cache state, so treat the ratios as the signal, not the milliseconds.

Warm is no longer faster than cold in single-run latency in a way you can rely on. Cold is
now cheap enough that process startup dominates it, and the warm path pays two extra process
hops and a socket round trip instead of the sandbox setup cold performs. Measured burst on
this host: 16 concurrent `true` take ~24 ms wall cold, ~21 ms on a one-slot warm pool and
~24 ms on a four-slot pool (samples 24/20, 21/20, 24/20). The earlier host's warm/cold edge
(11.8 ms pool 1 / 12.6 ms cold, 10.9 ms pool 4) is not reproduced here: the wall is dominated
by cold fallbacks of the extra slots. Warm's one-time costs are `warm create` 23.9 ms and a
self-heal after a killed slot 28.1 ms (unmeasured on this host). Treat warm as a feature that
moves where the setup latency is paid.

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
- **WASM Support (Opt-in)**: Native WebAssembly execution mode using Wasmtime/WASI, enabled at build time with `--features wasm` (off by default to keep the release binary at ~8 MB).

## 🚧 Beta / Partial Features

- **Warm Fragments (Beta)**: Pre-sandboxed mother fragment per pool, forked and exec'd per request, with caller stdio passed over the socket and Ctrl+C relayed to the command. The pool shares one upper layer per image; the image itself is never modified. Multi-session concurrency supported per daemon, bounded by `max_sessions` (default 16, set at `warm create`); each session runs a live mother process (~10 MB RSS; ~17 MB including its shell), so 16 sessions is not free. May fall back to cold start.
- **Fragment Sessions (Beta / Partial)**: Named sandboxed fragment sessions (`phantom session create|list|attach|pause|unpause|kill`). Rung 1 (live execution + `attach` with 64 KiB pty replay) and Rung 1.5 (`pause` and `unpause` via cgroups v2 `cgroup.freeze`) are implemented. Sessions are isolated: each has its own on-disk layer (`~/.phantom/layers/session-<name>/upper`), removed on `session kill` or when the command exits. Sessions do not survive host reboot or daemon death; checkpoint/restore to disk is not implemented.
- **Pre-fork Spawn Pool (Beta)**: `phantom run --zygote` uses a pre-forked pool, but it cannot apply seccomp or Landlock and silently falls back to normal execution when a security policy is requested. This is a spawn accelerator with a historical name; it has nothing to do with saving or resuming a fragment.
- **BPF-LSM (Partial)**: Optional and requires kernel 5.7+ plus `CAP_SYS_ADMIN` (root); it degrades to no BPF-LSM enforcement otherwise. The unified privilege prompt can re-run the CLI under `sudo`, preserving `HOME` so the elevated run still sees the user's images, pools and config; the password is read by `sudo`, never by phantom.

## ❌ Not Implemented

- **Checkpoint / restore to disk**: Dumping process state (via CRIU or equivalent) to survive a daemon restart or host reboot is not implemented.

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

Distributed under the MIT License. See `LICENSE` for more information.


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
