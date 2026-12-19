# D5 Implementation Plan — Per-Session Daemon Handling

Verified against `main` at `09b9a1b101fbeeb4a78de310d3620bc551bb0c9a` (`2026-12-19`).

## Verified Defect Status

- **D5 (Open — primary blocker for live + `attach`):**
  - `WarmDaemon::run` (`src/cli/phantom-cli/src/daemon/warm.rs:1733-1747`) and `WarmDaemon::run_test_loop` (`warm.rs:2364-2374`) run `self.handle_client(&mut s)` inline inside `tokio::task::block_in_place`.
  - None of the handler methods actually mutate `WarmDaemon` directly: `running` is `Arc<AtomicBool>`, counters are `Arc<AtomicU64>`, and `children` is `Arc<Mutex<HashMap<u32, ChildProcess>>>`.
  - `handle_client`, `handle_exec`, and `execute_command` are all private to `daemon/warm.rs` (zero external callers in `daemon/tests.rs`, `commands/warm.rs`, or `commands/run.rs`).
- **D3 (Open):** v1 single-request/single-response framing lives in `daemon/warm.rs:53-115` (`PROTOCOL_MAGIC = 0x50484E54`, `PROTOCOL_VERSION = 1`, `HEADER_SIZE = 10`).
- **D4 (Open):** `exec_in_daemon` (`daemon/warm.rs:2672-2752`) retries the full request up to 3x on connect, write, and read/proxy failures.
- **D8 (Fixed on `main`):** `sync_all()` is already removed from `FragmentPool::save_locked()` (`src/cli/phantom-cli/src/fragment_pool.rs:426`). Only the status table in `docs/architecture/components/warm-exec-v2.md` still says `Open`.

## Minimal Step 1: Decouple Accept Loop (`daemon/warm.rs` only)

1. Extract `#[derive(Clone)] struct DaemonShared`:
   - `config: Arc<DaemonConfig>`
   - `daemon_id: u64`
   - `start_time: Instant`
   - `running: Arc<AtomicBool>`
   - `children: Arc<Mutex<HashMap<u32, ChildProcess>>>`
   - `total_requests: Arc<AtomicU64>`
   - `failed_requests: Arc<AtomicU64>`
   - `total_response_time_ms: Arc<AtomicU64>`
   - `cgroup_active: Arc<AtomicBool>`
   - `pid: u32`
   - `mother_fd: Arc<Mutex<Option<UnixStream>>>` (guards daemon↔mother frames against interleaving)
2. Keep `listener`, `metrics_server_handle`, `mother_pid`, and `mother_cgroup` on `WarmDaemon` so `cleanup()` / `Drop` stay unchanged (`cleanup()` acquires `mother_fd.lock()` to take the fd).
3. Move `handle_client`, `handle_exec`, `execute_command`, `handle_health_check`, `handle_get_metrics`, `get_health_status`, `record_request`, `prune_dead_children`, `export_prometheus_metrics`, `send_response`, and `send_error` onto `DaemonShared` (taking `&self`).
4. In both `WarmDaemon::run` (`1733-1747`) and `WarmDaemon::run_test_loop` (`2364-2374`), replace `tokio::task::block_in_place(|| ...)` with:
   ```rust
   let shared = self.shared.clone();
   tokio::task::spawn_blocking(move || { ... });
   ```

## Important Follow-On Caveats

- This step unblocks concurrent `HealthCheck`, `GetMetrics`, and `Shutdown`, and stops accept-loop head-of-line blocking with zero external API churn.
- True parallel `Exec` execution still requires a second step because `mother_loop` (`warm.rs:1013-1098`) calls `wait_for_child_interruptible` synchronously (`line 1075`) before reading the next frame.
- After D5 lands, follow with D3/D4 (`ExecV2` frames `0x10..0x1D`, removing whole-request retries after `ExecStarted`), then the resume ladder: **live + `attach`** → **`freeze`** (`cgroup.freeze` / `SIGSTOP`) → **CRIU**.

## Verification Commands (from `.github/workflows/ci.yml`)

```sh
cargo build --release --locked --workspace
cargo nextest run --locked --workspace --profile ci --no-fail-fast
cargo test --locked --workspace --doc
cargo fmt --all --check
cargo clippy --locked --workspace --all-targets -- -D warnings
```
