# Rootless Checkpoint / Restore Architecture (Rung 2 — Zero-CRIU)

**Crate:** `src/core/checkpoint-rs`  
**CLI:** `phantom session checkpoint <name> [--leave-running]` / `phantom session restore <name>`  
**Target:** Linux `x86_64` (kernel 5.6+ for `pidfd_getfd`, rootless, zero host `CAP_SYS_ADMIN`, zero CRIU dependency)

---

## 1. Design Philosophy

Phantom Fragment's Rung 2 checkpoint/restore splits cleanly along the Rust/Zig boundary:

- **Rust host orchestrator (`src/core/checkpoint-rs/src/`):** Handles `PTRACE_SEIZE` lifecycle, `/proc` parsing, `pidfd_open`/`pidfd_getfd` FD inspection, `process_vm_readv` memory streaming, on-disk bundle serialization, and `phantom-cli` session integration.
- **Freestanding Zig PIC blobs (`src/core/checkpoint-rs/zig/`):** Compiled with `zig build-obj -target x86_64-freestanding -O ReleaseSmall -fPIC -fno-stack-check -fno-stack-protector`, linked via custom flat linker scripts (`parasite.ld`, `restorer.ld`), and stripped to raw position-independent binaries via `objcopy -O binary`. Zero libc, zero relocations, zero external symbols, entry `_start` at byte offset `0`.

| Blob | Size | Role |
|------|------|------|
| `parasite.bin` | **312 bytes** | Injected into tracee to read kernel state not exposed in `/proc` |
| `restorer.bin` | **1,584 bytes** | Trampoline in fresh child that reconstructs address space and executes `rt_sigreturn` |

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

Five subtle `x86_64` Linux kernel behaviors had to be handled explicitly for reliable rootless restore:

1. **Syscall auto-restart on `ptrace` injection (`orig_rax`):**  
   When `PTRACE_INTERRUPT` stops a process inside a restartable syscall (`pause`, `nanosleep`, `read`), `orig_rax` holds the syscall number and `rax` holds `-ERESTART*`. Before executing `exec_remote_syscall` or `run_parasite`, the host sets `orig_rax = u64::MAX` (`-1`) and `rax = 0` so the kernel does not rewind `rip -= 2` and restart the old syscall instead of running the injected code. Restoring `orig_regs` verbatim on cure lets the original syscall cleanly restart when `--leave-running` detaches.
2. **glibc `rseq` unregistration before `munmap`:**  
   glibc 2.35+ registers a restartable sequence (`rseq`) struct inside TLS, and `fork()` inherits `current->rseq` into the child. If `restorer.zig` unmaps the child's old TLS without unregistering `rseq`, the kernel's `rseq_handle_notify_resume` faults trying to read the unmapped `rseq` struct and kills the process with `SIGSEGV (SI_KERNEL)`. `restore.rs` forks with raw `SYS_fork` and explicitly calls `SYS_rseq(fs_base + __rseq_offset, max(__rseq_size, 32), RSEQ_FLAG_UNREGISTER, 0x53053053)` before jumping to `restorer.bin`.
3. **GNU_RELRO (`r--p`) dirty-page preservation:**  
   `ld.so` relocates `.got` and then `mprotect`s it read-only (`r--p`). Re-mapping `r--p` file-backed VMAs straight from disk reverts GOT entries to unrelocated file offsets. `dump.rs` diffs `r--p` private file mappings against the backing file page-by-page and saves only modified pages (keeping `pages.img` compact while preserving RELRO).
4. **`FP_XSTATE_MAGIC2` trailer for `rt_sigreturn`:**  
   `PTRACE_GETREGSET(NT_X86_XSTATE)` populates `_fpx_sw_bytes.magic1 = FP_XSTATE_MAGIC1` and `xstate_size`, but omits the 4-byte `FP_XSTATE_MAGIC2` trailer at `fp[xstate_size]` expected by `rt_sigreturn`. `restorer.zig` always writes `extended_size = xstate_size + 4` and `FP_XSTATE_MAGIC2` at `fp[xstate_size]`.
5. **Hardened `/proc/<pid>/pagemap` `EACCES` fallback:**  
   When a container or hardened kernel denies `/proc/<pid>/pagemap` to unprivileged users, `procfs::read_resident_pages` falls back to scanning the VMA range via `process_vm_readv` and skipping unreadable/all-zero anonymous pages.

---

## 4. On-Disk Checkpoint Bundle Format

Stored at `~/.phantom/checkpoints/<session_name>/`:

- `manifest.json` — schema version, `pid`, `arch`, `kernel_release` (checked on restore for vDSO ABI safety), timestamps, and counts.
- `proc.json` — `RestorerRegs` (216 B `user_regs_struct`), `xstate`, `sigmask`, `ParasiteOutput`, VMA table + backing file paths, sparse `RestorerPageRun` index, FD table + `SavedFdPayload` descriptors, and `cwd`.
- `pages.img` — contiguous binary image of resident non-zero/dirty 4 KiB pages.
- `fds/` — captured payloads for `memfd`s (`memfd_<fd>.bin`), unlinked `(deleted)` files (`deleted_<fd>.bin`), and unread pipe buffers (`pipe_<inode>.bin`).
- `upper/` — snapshot of the session's isolated overlay upper layer (`~/.phantom/layers/session-<name>/upper`).

---

## 5. Restorer Trampoline Sequence (`zig/restorer.zig`)

Mapped into a non-colliding high virtual address range (`find_trampoline_addr`), entered with SysV-aligned private stack (`rsp % 16 == 8`):

1. Verify `args.magic == 0x5046_5245_5354_5231` (`"PFRESTR1"`).
2. `munmap` all temporary loader VMAs (`unmaps[0..unmap_count]`).
3. `mremap` current `[vdso]` to `saved_vdso_addr` (same-kernel vDSO relocation).
4. `mmap(MAP_FIXED_NOREPLACE, PROT_READ|PROT_WRITE)` every saved VMA (skipping `[vdso]`/`[vvar]`).
5. `pread64` all `RestorerPageRun`s from `pages_fd` into target VMAs.
6. `mprotect` every VMA to its exact saved permissions (`rwx`).
7. Restore `sigaction`s (`1..64`), `sigaltstack`, `setitimer` (`0..2`), and `arch_prctl(ARCH_SET_FS)`.
8. Close `pages_fd` and all temporary VMA backing file FDs (`close_fds`).
9. Build 64-byte-aligned Linux `x86_64` `ucontext_t` + `fpstate`/`xstate` (with `FP_XSTATE_MAGIC2`) in `sigframe_scratch`, pivot `rsp = uc_addr`, and execute `SYS_rt_sigreturn (15)` — atomically restoring all registers, flags, FP/SIMD state, and signal mask directly into the frozen instruction.

---

## 6. Current Capabilities vs. Next Milestones

**Verified live (17/17 tests in `checkpoint-rs`):**
- Single-process rootless checkpoint -> `SIGKILL` -> disk restore -> `rt_sigreturn` (heap state, open regular files with seek offsets, RELRO GOT, custom `SIGUSR1` handlers).
- `--leave-running` cure (both original and restored clone continue independently).
- Special FDs via `pidfd_getfd`: self-paired pipes with unread buffered bytes, unlinked `(deleted)` files with seek offsets, and `memfd_create` descriptors.
- `phantom session checkpoint <name> [--leave-running]` and `phantom session restore <name>` with `SessionState::Checkpointed` and overlay `upper` layer snapshotting.

**Remaining for Full Multi-Process / Sandboxed Session Restore (Phase 2/3):**
- Multi-process tree dump & restore (`clone3` with `set_tid` inside a fresh user+PID namespace for exact PID/PGID/SID reconstruction).
- Re-binding restored session FDs `0, 1, 2` to a fresh warm-daemon PTY slave (using `RestoreOptions::stdio_fds`) so `phantom session attach` works seamlessly after restore.
- Re-applying Landlock + seccomp + capability drop inside `restorer.zig` right before `rt_sigreturn` (currently the restorer completes before sandbox re-confinement).
- Cross-kernel vDSO proxy trampoline (currently guarded by `uname -r` equality check).
