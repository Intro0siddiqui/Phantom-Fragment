# Rootless Checkpoint / Restore Architecture (Rung 2 — Zero-CRIU)

**Crate:** `src/core/checkpoint-rs`  
**CLI:** `phantom session checkpoint <name> [--leave-running] [--parent <bundle>] [--tree]` / `phantom session restore <name> [--user-pid-ns] [--preserve-pid <pid>] [--tree]` / `phantom session compact <name>`  
**Target:** Linux `x86_64` (kernel 5.6+ for `pidfd_getfd`, rootless, zero host `CAP_SYS_ADMIN`, zero CRIU dependency)

---

## 1. Design Philosophy

Phantom Fragment's Rung 2 checkpoint/restore splits cleanly along the Rust/Zig boundary:

- **Rust host orchestrator (`src/core/checkpoint-rs/src/`):** Uses workspace `nix 0.31` for POSIX/ptrace/PTY/namespace wrappers with `unsafe` strictly confined to OS/FFI boundaries. Handles simultaneous multi-thread `PTRACE_SEIZE` lifecycle, `/proc` parsing, `pidfd_open`/`pidfd_getfd` FD inspection, `process_vm_readv` memory streaming, incremental dirty-page delta bundles, socket & TTY state capture/restore, rootless user+PID namespace isolation with `ns_last_pid` PID preservation, and `phantom-cli` session integration.
- **Freestanding Zig PIC blobs (`src/core/checkpoint-rs/zig/`):** Compiled with `zig build-obj -target x86_64-freestanding -O ReleaseSmall -fPIC -fno-stack-check -fno-stack-protector`, linked via custom flat linker scripts (`parasite.ld`, `restorer.ld`), and stripped to raw position-independent binaries via `objcopy -O binary`. Zero libc, zero relocations, zero external symbols, entry `_start` at byte offset `0`.

| Blob | Size | Role |
|------|------|------|
| `parasite.bin` | **312 bytes** | Injected into tracee to read kernel state not exposed in `/proc` |
| `restorer.bin` | **2,182 bytes** | Multi-thread trampoline in fresh child that reconstructs address space, applies Step 7b sandbox re-confinement, spawns worker threads via `SYS_clone` + futex barrier, and executes `rt_sigreturn` |

---

## 2. Why Zero-I/O Parasite Works Rootless Under Seccomp

`PTRACE_O_SUSPEND_SECCOMP` requires host `CAP_SYS_ADMIN` (init userns), so a rootless parasite runs *under* any active seccomp and Landlock rules. To avoid needing sockets, pipes, or filesystem access inside the target:

1. **Host reads memory & FDs from outside:** `process_vm_readv` reads memory pages directly, and `pidfd_open(434)` + `pidfd_getfd(438)` duplicates target FDs into the host process rootlessly (under standard `PTRACE_MODE_ATTACH_REALCREDS`).
2. **Parasite only executes seccomp-safe, pathless read syscalls:**
   - `SYS_rt_sigaction (13)` for signals `1..64` (skipping `SIGKILL=9`, `SIGSTOP=19`)
   - `SYS_sigaltstack (131)`
   - `SYS_getitimer (36)` (`REAL`, `VIRTUAL`, `PROF`)
   - `SYS_arch_prctl (158)` (`ARCH_GET_FS`, `ARCH_GET_GS`)
   - `SYS_brk (12)` (`brk(0)`)
3. **Zero-IPC return:** The parasite writes a fixed `#[repr(C)]` `ParasiteOutput` (`2,208` bytes) to `rdi` (page 1 of a 2-page `RWX` scratch mapping) and executes `int3` (`0xCC`). The host catches `SIGTRAP`, reads `ParasiteOutput` via `process_vm_readv`, restores original registers, and `remote_munmap`s the 2 scratch pages.

---

## 3. Hard-Won Linux Kernel Invariants (Verified Live)

Six subtle `x86_64` Linux kernel behaviors had to be handled explicitly for reliable rootless restore:

1. **`PTRACE_SINGLESTEP` fast path to avoid `FOLL_FORCE` COW zeroing on `r-xp` text:**  
   When `PTRACE_INTERRUPT` stops a tracee at a syscall boundary (`rip - 2 == [0x0f, 0x05]`), executing `exec_remote_syscall` via `PTRACE_POKEDATA` on an `r-xp` shared library page (`libc.so.6`) triggers a `FOLL_FORCE` COW path that can zero surrounding instructions on `--leave-running` cure. `ptrace.rs` detects an existing `syscall` instruction at `rip - 2` and runs `PTRACE_SINGLESTEP` directly with zero code patching.
2. **Syscall auto-restart on `ptrace` injection (`orig_rax` / `is_erestart`):**  
   When `PTRACE_INTERRUPT` stops a process inside a restartable syscall (`pause`, `nanosleep`, `read`), `orig_rax` holds the syscall number and `rax` holds `-ERESTART*`. Before executing `exec_remote_syscall` or `run_parasite`, the host sets `orig_rax = u64::MAX` (`-1`) and `rax = 0` so the kernel does not rewind `rip -= 2` and restart the old syscall instead of running the injected code. On restore, `is_erestart(rax)` matches `-512` (`-ERESTARTSYS`), `-513` (`-ERESTARTNOINTR`), `-514` (`-ERESTARTNOHAND`), and `-516` (`-ERESTART_RESTARTBLOCK`) — explicitly excluding `-515` (`-ENOIOCTLCMD`) — and normalizes them to `-EINTR` so restored syscalls do not re-enter uninitialized kernel restart blocks.
3. **glibc `rseq` unregistration before `munmap`:**  
   glibc 2.35+ registers a restartable sequence (`rseq`) struct inside TLS, and `fork()` inherits `current->rseq` into the child. If `restorer.zig` unmaps the child's old TLS without unregistering `rseq`, the kernel's `rseq_handle_notify_resume` faults trying to read the unmapped `rseq` struct and kills the process with `SIGSEGV (SI_KERNEL)`. `restore.rs` forks with raw `SYS_fork` and explicitly calls `SYS_rseq(fs_base + __rseq_offset, max(__rseq_size, 32), RSEQ_FLAG_UNREGISTER, 0x53053053)` before jumping to `restorer.bin`.
4. **GNU_RELRO (`r--p`) dirty-page preservation:**  
   `ld.so` relocates `.got` and then `mprotect`s it read-only (`r--p`). Re-mapping `r--p` file-backed VMAs straight from disk reverts GOT entries to unrelocated file offsets. `dump.rs` diffs `r--p` private file mappings against the backing file page-by-page and saves only modified pages (keeping `pages.img` compact while preserving RELRO).
5. **`FP_XSTATE_MAGIC2` trailer and strict 64 KiB `NT_X86_XSTATE` cap:**  
   `ptrace.rs::get_xstate()` dynamically doubles the `PTRACE_GETREGSET(NT_X86_XSTATE)` buffer from `INITIAL_XSTATE_LEN` (4 KiB) up to a strict `MAX_XSTATE_LEN` (64 KiB / `65536` bytes), returning an error rather than silently truncating if the kernel fills or exceeds 64 KiB. On restore, because `NT_X86_XSTATE` omits the 4-byte `FP_XSTATE_MAGIC2` trailer at `fp[xstate_size]` expected by `rt_sigreturn`, `restorer.zig` always writes `extended_size = xstate_size + 4` and `FP_XSTATE_MAGIC2`.
6. **Hardened `/proc/<pid>/pagemap` `EACCES` fallback:**  
   When a container or hardened kernel denies `/proc/<pid>/pagemap` to unprivileged users, `procfs::read_resident_pages` falls back to scanning the VMA range via `process_vm_readv` and skipping unreadable/all-zero anonymous pages.
7. **Exact `clear_child_tid` capture via `prctl(PR_GET_TID_ADDRESS)` (glibc 2.41+):**  
   To support both older glibc (`pd->tid` at `fs_base + 0x2d0`) and glibc 2.41+ (`pd->joinstate`), `dump.rs` maps a temporary RW scratch page (after VMA dumping so it never enters the snapshot) and calls `ptrace.rs::get_clear_child_tid()` (`prctl(PR_GET_TID_ADDRESS, scratch_addr)`). Only if `PR_GET_TID_ADDRESS` is unavailable (`CONFIG_CHECKPOINT_RESTORE` off) does it fall back to checking `fs_base + 0x2d0` and a VMA-clamped scan from `fs_base + 0x200`.

---

## 4. On-Disk Checkpoint Bundle Format

Stored at `~/.phantom/checkpoints/<session_name>/`:

- `manifest.json` — schema version, `pid`, `arch`, `kernel_release` (used to trigger the cross-kernel vDSO proxy trampoline on mismatch), optional `parent_bundle` path for incremental delta chains, timestamps, and counts.
- `proc.json` — main thread `RestorerRegs` (216 B `user_regs_struct`), `xstate`, `sigmask`, `ParasiteOutput`, per-thread `ThreadSnapshot` list (every TID's regs, `xstate`, `sigmask`, `fs_base`/`gs_base`, `clear_child_tid` from `PR_GET_TID_ADDRESS`), VMA table + backing file paths, sparse `RestorerPageRun` index, FD table + `SavedFdPayload` descriptors (`Regular`, `Memfd`, `DeletedFile`, `Pipe`, `EventFd`, `TimerFd`, `Epoll`, `UnixSocketPair`, `ListeningSocket`, `TcpRepairSocket`, `Tty`), optional `vdso_symbols` (`VdsoSymbolMap` for cross-kernel proxy restoration), and `cwd`.
- `pages.img` — contiguous binary image of resident non-zero/dirty 4 KiB pages (or only pages modified relative to `parent_bundle` for incremental checkpoints).
- `fds/` — captured payloads for `memfd`s (`memfd_<fd>.bin`), unlinked `(deleted)` files (`deleted_<fd>.bin`), unread pipe buffers (`pipe_<inode>.bin`), and unread `AF_UNIX` stream/datagram socket queues.
- `upper/` — snapshot of the session's isolated overlay upper layer (`~/.phantom/layers/session-<name>/upper`).

---

## 5. Multi-Thread Restorer Trampoline Sequence (`zig/restorer.zig`)

Mapped into a non-colliding high virtual address range (`find_trampoline_addr`), entered with SysV-aligned private stack (`rsp % 16 == 8`). ABI structures: `RestorerArgs` (**2,584 bytes**, align 8; trailing sandbox fields `sandbox_flags@2544`, `landlock_fd@2548`, `seccomp_prog_ptr@2552`, `seccomp_flags@2560`, `_sb_pad@2564`, `cap_bset_drop_mask@2568`, `capset_data_ptr@2576`) and per-worker `RestorerThread` (**280 bytes**, align 8):

1. Verify `args.magic == 0x5046_5245_5354_5231` (`"PFRESTR1"`).
2. `munmap` all temporary loader VMAs (`unmaps[0..unmap_count]`).
3. `mremap` current `[vdso]` to `saved_vdso_addr` (same-kernel vDSO relocation).
4. `mmap(MAP_FIXED_NOREPLACE, PROT_READ|PROT_WRITE)` every saved VMA (skipping `[vdso]`/`[vvar]`).
5. `pread64` all `RestorerPageRun`s from `pages_fd` (materialized via resolved delta chain memfd when `parent_bundle` is set) into target VMAs.
6. `mprotect` every VMA to its exact saved permissions (`rwx`).
7. Restore `sigaction`s (`1..64`), `sigaltstack`, and `setitimer` (`0..2`).
8. Close `pages_fd` and all temporary VMA backing file FDs (`close_fds`).
8b. **Step 7b — Sandbox re-confinement** (before `spawnWorker`, so all threads inherit the restrictions without requiring `TSYNC`): apply `PR_SET_NO_NEW_PRIVS` (die `109`), `PR_CAPBSET_DROP` (die `110`), `SYS_landlock_restrict_self` (die `111`), `SYS_seccomp(SECCOMP_SET_MODE_FILTER)` (die `112`), and `SYS_capset` (die `113`).
9. For each worker in `workers[0..worker_count]`, invoke `SYS_clone(CLONE_VM|CLONE_FS|CLONE_FILES|CLONE_SIGHAND|CLONE_THREAD|CLONE_SYSVSEM, worker_stack_top, 0, 0, 0)` passing `worker_ptr`/`barrier_ptr`/`total_threads`/`&workerEntry` in callee-saved registers (`r12..r15`) so the child switches to its own trampoline stack without touching the parent stack.
10. Each worker sets `ARCH_SET_FS`/`ARCH_SET_GS` and `set_tid_address(clear_child_tid)`, builds its 64-byte-aligned `ucontext_t` + `xstate` in its own `sigframe_scratch`, synchronizes on the shared `futex` barrier (`barrierWait`), and executes `SYS_rt_sigreturn (15)`. The main thread joins the same barrier and executes `SYS_rt_sigreturn (15)` simultaneously.

---

## 6. Completed Capabilities (Phase 1 + Phase 2 + Phase 3)

**Verified live (35/35 tests in `checkpoint-rs`, 5/5 in `phantom daemon::warm::tests`, 4/4 in `phantom session::tests`):**
- Single- and multi-threaded (`pthread_create`) rootless checkpoint -> `SIGKILL` -> disk restore -> synchronized `rt_sigreturn` (heap state, open regular files with seek offsets, RELRO GOT, custom `SIGUSR1` handlers, TLS `fs_base` + worker join).
- Zero-patch `--leave-running` cure via `PTRACE_SINGLESTEP` fast path (both original and restored clone continue independently with zero `FOLL_FORCE` COW corruption).
- Special FDs via `pidfd_getfd`: self-paired pipes with unread buffered bytes, unlinked `(deleted)` files with seek offsets, `memfd_create` descriptors, `eventfd`, `timerfd`, `epoll` (with exact `epoll_data.u64` watches), and TTY `termios`/`TIOCGWINSZ` state.
- Network & IPC sockets (`net.rs`): `AF_UNIX` `SOCK_STREAM` and framed `SOCK_DGRAM` socketpairs with unread queue preservation, listening `AF_INET`/`AF_INET6` TCP sockets (`SO_REUSEADDR`/`SO_REUSEPORT` + `bind` + `listen`), and established TCP `TCP_REPAIR` capture and restore (`capture_established_tcp` + `restore_tcp_repair_socket`: sets rewound `TCP_QUEUE_SEQ` before `bind`/`connect`, injects queue bytes after `connect` to avoid `EPIPE`/`EPERM`, and exits `TCP_REPAIR_QUEUE = 0` / `TCP_REPAIR = 0`), verified by `live_tcp_repair_capture_in_rootless_netns` and `live_tcp_repair_roundtrip_in_rootless_netns`.
- Incremental dirty-page delta checkpoints (`checkpoint_pid_incremental` + `load_bundle_resolved` + `compact_bundle` + `--parent <bundle>`), writing only pages modified relative to the parent bundle and compacting delta chains into standalone bundles.
- Rootless PID preservation (`--user-pid-ns` / `--preserve-pid <pid>`): unshares `CLONE_NEWUSER | CLONE_NEWPID`, writes `/proc/sys/kernel/ns_last_pid = target - 1` inside the new PID namespace's PID 1 helper, and forks the restored process at the exact target PID.
- `phantom session checkpoint <name> [--leave-running] [--parent <bundle>]` and `phantom session restore <name> [--user-pid-ns] [--preserve-pid <pid>]` with `SessionState::Checkpointed`, overlay `upper` layer snapshotting, and detached `--internal-session-relay` (`daemon/relay.rs`) speaking the warm-daemon `Attach`/`Detach`/`Resize`/`Signal`/`ExecResponse` protocol for post-restore `phantom session attach`.
- Sandbox re-confinement inside `restorer.zig` Step 7b via `RestoreOptions::sandbox` (plus `PR_SET_PDEATHSIG(SIGKILL)` on `ns_init` and closing unique `stdio_fds > 2` after `dup2`).

- Multi-process tree restore (`tree.rs`) inside a single shared rootless `CLONE_NEWUSER | CLONE_NEWPID` namespace (`outer_wrapper` -> `ns_init` PID 1 reaper with `PR_SET_PDEATHSIG(SIGKILL)` -> recursive `root` -> `children`), reconstructing true `ppid` parent-child ownership, `setsid()`, and `setpgid()` before forking descendants, with ack-pipe-serialized `ns_last_pid` and explicit `report_wfd` closure prior to `exec_prepared_restore`; verified by `live_restore_process_tree_in_user_pid_ns`.

- `AF_INET6` `TCP_REPAIR` restore (`bind`/`connect` with `IPV6_V6ONLY=0` for IPv4-mapped `::ffff:...` addresses) plus `TCP_REPAIR_OPTIONS` (RFC 1323: `TCPOPT_SACK_PERMITTED`, `TCPOPT_WINDOW`, `TCPOPT_TIMESTAMP`, `TCPOPT_MAXSEG`, `TCP_TIMESTAMP`) and `TCP_REPAIR_WINDOW` capture/restore with backwards-compatible `#[serde(default)]` fields in `bundle.rs`; plus link-local IPv6 `local_scope_id`/`remote_scope_id` persistence and pre-connect `TCP_MAXSEG` (`snd_mss + 12`) preservation across `TCP_REPAIR=0`; verified by `live_tcp_repair_roundtrip_in_rootless_netns`, `live_tcp6_repair_roundtrip_in_rootless_netns`, and `live_tcp6_linklocal_scope_id_and_mtu1500_mss_in_rootless_netns`.
