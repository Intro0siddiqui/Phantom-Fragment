//! ptrace-based host control for seizing a tracee, inspecting/modifying registers
//! and memory, running remote mmap/munmap stubs, and executing a parasite blob.

use crate::abi::ParasiteOutput;
use anyhow::{Context, Result, bail};
use std::io;
use std::mem::{MaybeUninit, size_of};

const NT_PRSTATUS: libc::c_long = 1;
const NT_X86_XSTATE: libc::c_long = 0x202;
const PTRACE_EVENT_STOP: i32 = 128;
const INITIAL_XSTATE_LEN: usize = 4096;
const MAX_XSTATE_LEN: usize = 65536;
const PAGE_SIZE: usize = 4096;

/// x86_64 `syscall; int3` stub (3 bytes; 4 bytes saved/restored around `rip`).
const SYSCALL_INT3_STUB: [u8; 3] = [0x0f, 0x05, 0xcc];

/// Returns `true` when `rax` is one of the Linux kernel's internal
/// `ERESTART*` syscall-restart codes (`-ERESTARTSYS` = -512,
/// `-ERESTARTNOINTR` = -513, `-ERESTARTNOHAND` = -514,
/// `-ERESTART_RESTARTBLOCK` = -516). Excludes `-515` (`-ENOIOCTLCMD`).
pub(crate) fn is_erestart(rax: i64) -> bool {
    matches!(rax, -512 | -513 | -514 | -516)
}

/// RAII guard for a process seized via `PTRACE_SEIZE` + `PTRACE_INTERRUPT`.
///
/// Detaches on drop unless the tracee has already been marked killed/exited.
pub struct SeizedProcess {
    pid: i32,
    detached_or_dead: bool,
}

impl SeizedProcess {
    /// Attaches to `pid` using `PTRACE_SEIZE` and interrupts it into a
    /// `PTRACE_EVENT_STOP` state.
    pub fn seize(pid: i32) -> Result<Self> {
        let rc = unsafe { libc::ptrace(libc::PTRACE_SEIZE, pid, 0usize, 0usize) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            bail!("PTRACE_SEIZE({pid}) failed: {err}");
        }

        let mut proc_guard = Self {
            pid,
            detached_or_dead: false,
        };

        let rc = unsafe { libc::ptrace(libc::PTRACE_INTERRUPT, pid, 0usize, 0usize) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            bail!("PTRACE_INTERRUPT({pid}) failed: {err}");
        }

        proc_guard.wait_for_interrupt_stop()?;
        Ok(proc_guard)
    }

    pub fn pid(&self) -> i32 {
        self.pid
    }

    /// Marks the tracee as killed/exited so `Drop` skips `PTRACE_DETACH`.
    pub fn mark_dead(&mut self) {
        self.detached_or_dead = true;
    }

    /// Explicitly detaches from the tracee.
    pub fn detach(mut self) -> Result<()> {
        self.detach_inner()
    }

    fn detach_inner(&mut self) -> Result<()> {
        if self.detached_or_dead {
            return Ok(());
        }
        self.detached_or_dead = true;
        let rc = unsafe { libc::ptrace(libc::PTRACE_DETACH, self.pid, 0usize, 0usize) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            bail!("PTRACE_DETACH({}) failed: {err}", self.pid);
        }
        Ok(())
    }

    fn wait_status(&mut self) -> Result<i32> {
        use nix::sys::wait::{WaitStatus, waitpid};
        use nix::unistd::Pid;
        let pid = Pid::from_raw(self.pid);
        loop {
            match waitpid(pid, None) {
                Ok(WaitStatus::Exited(_, code)) => {
                    self.detached_or_dead = true;
                    bail!("tracee {} exited unexpectedly (code={code})", self.pid);
                }
                Ok(WaitStatus::Signaled(_, sig, _)) => {
                    self.detached_or_dead = true;
                    bail!("tracee {} killed unexpectedly (sig={sig})", self.pid);
                }
                Ok(WaitStatus::Stopped(_, sig)) => {
                    return Ok(((sig as i32) << 8) | 0x7f);
                }
                Ok(WaitStatus::PtraceEvent(_, sig, event)) => {
                    return Ok((event << 16) | ((sig as i32) << 8) | 0x7f);
                }
                Ok(WaitStatus::PtraceSyscall(_)) => {
                    return Ok(((libc::SIGTRAP | 0x80) << 8) | 0x7f);
                }
                Ok(_) => continue,
                Err(nix::errno::Errno::EINTR) => continue,
                Err(err) => bail!("waitpid({}) failed: {err}", self.pid),
            }
        }
    }

    fn wait_for_interrupt_stop(&mut self) -> Result<()> {
        loop {
            let status = self.wait_status()?;
            if libc::WIFSTOPPED(status) {
                let event = (status >> 16) & 0xffff;
                let sig = libc::WSTOPSIG(status);
                if event == PTRACE_EVENT_STOP || sig == libc::SIGSTOP || sig == libc::SIGTRAP {
                    return Ok(());
                }
                // Re-deliver any unrelated stop signal and keep waiting for the interrupt stop.
                self.cont(sig)?;
            }
        }
    }

    fn cont(&self, sig: i32) -> Result<()> {
        let rc = unsafe { libc::ptrace(libc::PTRACE_CONT, self.pid, 0usize, sig as usize) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            bail!("PTRACE_CONT({}, sig={sig}) failed: {err}", self.pid);
        }
        Ok(())
    }

    fn wait_for_trap(&mut self) -> Result<()> {
        loop {
            let status = self.wait_status()?;
            if libc::WIFSTOPPED(status) {
                let sig = libc::WSTOPSIG(status);
                if sig == libc::SIGTRAP {
                    return Ok(());
                }
                bail!(
                    "tracee {} stopped with unexpected signal {sig} (status={status:#x})",
                    self.pid
                );
            }
        }
    }

    /// Reads general-purpose registers via `PTRACE_GETREGSET(NT_PRSTATUS)`.
    pub fn get_regs(&self) -> Result<libc::user_regs_struct> {
        let mut regs = MaybeUninit::<libc::user_regs_struct>::zeroed();
        let mut iov = libc::iovec {
            iov_base: regs.as_mut_ptr() as *mut libc::c_void,
            iov_len: size_of::<libc::user_regs_struct>(),
        };
        let rc = unsafe {
            libc::ptrace(
                libc::PTRACE_GETREGSET,
                self.pid,
                NT_PRSTATUS as usize,
                &mut iov as *mut libc::iovec,
            )
        };
        if rc < 0 {
            let err = io::Error::last_os_error();
            bail!("PTRACE_GETREGSET(NT_PRSTATUS, {}) failed: {err}", self.pid);
        }
        Ok(unsafe { regs.assume_init() })
    }

    /// Writes general-purpose registers via `PTRACE_SETREGSET(NT_PRSTATUS)`.
    pub fn set_regs(&self, regs: &libc::user_regs_struct) -> Result<()> {
        let mut iov = libc::iovec {
            iov_base: regs as *const libc::user_regs_struct as *mut libc::c_void,
            iov_len: size_of::<libc::user_regs_struct>(),
        };
        let rc = unsafe {
            libc::ptrace(
                libc::PTRACE_SETREGSET,
                self.pid,
                NT_PRSTATUS as usize,
                &mut iov as *mut libc::iovec,
            )
        };
        if rc < 0 {
            let err = io::Error::last_os_error();
            bail!("PTRACE_SETREGSET(NT_PRSTATUS, {}) failed: {err}", self.pid);
        }
        Ok(())
    }

    /// Reads extended floating-point/SIMD state via `PTRACE_GETREGSET(NT_X86_XSTATE)`.
    ///
    /// Dynamically grows the buffer up to `MAX_XSTATE_LEN` so CPUs with large
    /// XSAVE areas (e.g. AVX-512, AMX) are never truncated — passing a
    /// truncated XSAVE buffer back to `PTRACE_SETREGSET` fails with `EFAULT`.
    pub fn get_xstate(&self) -> Result<Vec<u8>> {
        let mut cap = INITIAL_XSTATE_LEN;
        loop {
            let mut buf = vec![0u8; cap];
            let mut iov = libc::iovec {
                iov_base: buf.as_mut_ptr() as *mut libc::c_void,
                iov_len: buf.len(),
            };
            let rc = unsafe {
                libc::ptrace(
                    libc::PTRACE_GETREGSET,
                    self.pid,
                    NT_X86_XSTATE as usize,
                    &mut iov as *mut libc::iovec,
                )
            };
            if rc < 0 {
                let err = io::Error::last_os_error();
                bail!(
                    "PTRACE_GETREGSET(NT_X86_XSTATE, {}) failed: {err}",
                    self.pid
                );
            }
            if iov.iov_len < cap {
                buf.truncate(iov.iov_len);
                return Ok(buf);
            }
            if cap >= MAX_XSTATE_LEN && iov.iov_len == cap {
                bail!(
                    "PTRACE_GETREGSET(NT_X86_XSTATE, {}) filled max buffer ({MAX_XSTATE_LEN} bytes); XSAVE state may be truncated",
                    self.pid
                );
            }
            if cap >= MAX_XSTATE_LEN {
                bail!(
                    "PTRACE_GETREGSET(NT_X86_XSTATE, {}) returned {} bytes exceeding max buffer ({MAX_XSTATE_LEN} bytes)",
                    self.pid,
                    iov.iov_len
                );
            }
            cap = (cap * 2).min(MAX_XSTATE_LEN);
        }
    }

    /// Writes extended floating-point/SIMD state via `PTRACE_SETREGSET(NT_X86_XSTATE)`.
    pub fn set_xstate(&self, xstate: &[u8]) -> Result<()> {
        if xstate.is_empty() {
            return Ok(());
        }
        // `PTRACE_SETREGSET` writes the consumed length back into `iov.iov_len`,
        // so `iov` must be passed as a mutable pointer.
        let mut iov = libc::iovec {
            iov_base: xstate.as_ptr() as *mut libc::c_void,
            iov_len: xstate.len(),
        };
        let rc = unsafe {
            libc::ptrace(
                libc::PTRACE_SETREGSET,
                self.pid,
                NT_X86_XSTATE as usize,
                &mut iov as *mut libc::iovec,
            )
        };
        if rc < 0 {
            let err = io::Error::last_os_error();
            bail!(
                "PTRACE_SETREGSET(NT_X86_XSTATE, {}) failed: {err}",
                self.pid
            );
        }
        Ok(())
    }

    /// Reads tracee memory via `process_vm_readv`.
    pub fn read_mem(&self, addr: u64, buf: &mut [u8]) -> Result<()> {
        if buf.is_empty() {
            return Ok(());
        }
        let len = buf.len();
        let mut local_iov = [std::io::IoSliceMut::new(buf)];
        let remote_iov = [nix::sys::uio::RemoteIoVec {
            base: addr as usize,
            len,
        }];
        let n = nix::sys::uio::process_vm_readv(
            nix::unistd::Pid::from_raw(self.pid),
            &mut local_iov,
            &remote_iov,
        )
        .with_context(|| {
            format!(
                "process_vm_readv({}, {addr:#x}, len={len}) failed",
                self.pid
            )
        })?;
        if n != len {
            bail!(
                "process_vm_readv({}, {addr:#x}) short read: {n}/{len}",
                self.pid
            );
        }
        Ok(())
    }

    /// Writes tracee memory via `process_vm_writev`, falling back to `PTRACE_POKEDATA`
    /// when writing to read-only executable pages (e.g. injecting `syscall; int3`).
    pub fn write_mem(&self, addr: u64, data: &[u8]) -> Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        let local_iov = [std::io::IoSlice::new(data)];
        let remote_iov = [nix::sys::uio::RemoteIoVec {
            base: addr as usize,
            len: data.len(),
        }];
        if let Ok(n) = nix::sys::uio::process_vm_writev(
            nix::unistd::Pid::from_raw(self.pid),
            &local_iov,
            &remote_iov,
        ) && n == data.len()
        {
            return Ok(());
        }
        // Fallback for read-only code pages or partial writes.
        self.pokedata_write(addr, data)
    }

    fn peekdata_word(&self, aligned_addr: u64) -> Result<u64> {
        // Clear errno before PTRACE_PEEKDATA because -1 is a valid word.
        unsafe {
            *libc::__errno_location() = 0;
        }
        let word =
            unsafe { libc::ptrace(libc::PTRACE_PEEKDATA, self.pid, aligned_addr as usize, 0) };
        let err = io::Error::last_os_error();
        if word == -1 && err.raw_os_error().unwrap_or(0) != 0 {
            bail!(
                "PTRACE_PEEKDATA({}, {aligned_addr:#x}) failed: {err}",
                self.pid
            );
        }
        Ok(word as u64)
    }

    fn pokedata_write(&self, addr: u64, data: &[u8]) -> Result<()> {
        let mut offset = 0usize;
        while offset < data.len() {
            let cur = addr + offset as u64;
            let word_addr = cur & !7u64;
            let byte_off = (cur & 7u64) as usize;
            let chunk = (data.len() - offset).min(8 - byte_off);

            let mut word_bytes = if chunk == 8 {
                [0u8; 8]
            } else {
                self.peekdata_word(word_addr)?.to_ne_bytes()
            };
            word_bytes[byte_off..byte_off + chunk].copy_from_slice(&data[offset..offset + chunk]);
            let word = u64::from_ne_bytes(word_bytes);

            let rc = unsafe {
                libc::ptrace(
                    libc::PTRACE_POKEDATA,
                    self.pid,
                    word_addr as usize,
                    word as usize,
                )
            };
            if rc < 0 {
                let err = io::Error::last_os_error();
                bail!(
                    "PTRACE_POKEDATA({}, {word_addr:#x}) failed: {err}",
                    self.pid
                );
            }
            offset += chunk;
        }
        Ok(())
    }

    /// Executes a single injected syscall in the tracee by temporarily replacing
    /// 4 bytes at `orig_regs.rip` with `syscall; int3`, running to `SIGTRAP`,
    /// returning `rax`, and restoring the original bytes and registers.
    fn exec_remote_syscall(&mut self, nr: u64, args: [u64; 6]) -> Result<u64> {
        let orig_regs = self.get_regs()?;
        let rip = orig_regs.rip;

        let mut sc_regs = orig_regs;
        sc_regs.rax = nr;
        sc_regs.orig_rax = u64::MAX;
        sc_regs.rdi = args[0];
        sc_regs.rsi = args[1];
        sc_regs.rdx = args[2];
        sc_regs.r10 = args[3];
        sc_regs.r8 = args[4];
        sc_regs.r9 = args[5];

        // Fast path: if tracee is already stopped right after a `syscall` (0f 05)
        // instruction, step over it with PTRACE_SINGLESTEP instead of patching
        // r-xp code pages (avoids FOLL_FORCE COW zeroing bugs on r-xp mappings).
        let mut prev2 = [0u8; 2];
        if rip >= 2 && self.read_mem(rip - 2, &mut prev2).is_ok() && prev2 == [0x0f, 0x05] {
            sc_regs.rip = rip - 2;
            let res = (|| -> Result<u64> {
                self.set_regs(&sc_regs)?;
                let rc = unsafe { libc::ptrace(libc::PTRACE_SINGLESTEP, self.pid, 0usize, 0usize) };
                if rc < 0 {
                    let err = io::Error::last_os_error();
                    bail!("PTRACE_SINGLESTEP({}) failed: {err}", self.pid);
                }
                self.wait_for_trap()?;
                let after = self.get_regs()?;
                Ok(after.rax)
            })();
            let restore_regs = self.set_regs(&orig_regs);
            restore_regs.context("restore original registers after remote syscall")?;
            return res;
        }

        // Fallback: patch `syscall; int3` at rip when not stopped at a syscall.
        let mut saved = [0u8; 4];
        self.read_mem(rip, &mut saved)
            .with_context(|| format!("save 4 bytes at rip={rip:#x}"))?;

        let mut patch = saved;
        patch[..3].copy_from_slice(&SYSCALL_INT3_STUB);
        self.write_mem(rip, &patch)
            .with_context(|| format!("inject syscall;int3 at rip={rip:#x}"))?;

        sc_regs.rip = rip;

        let res = (|| -> Result<u64> {
            self.set_regs(&sc_regs)?;
            self.cont(0)?;
            self.wait_for_trap()?;
            let after = self.get_regs()?;
            Ok(after.rax)
        })();

        // Always restore original code bytes and registers before returning.
        let restore_code = self.write_mem(rip, &saved);
        let restore_regs = self.set_regs(&orig_regs);
        restore_code.with_context(|| format!("restore 4 bytes at rip={rip:#x}"))?;
        restore_regs.context("restore original registers after remote syscall")?;

        res
    }

    /// Maps an anonymous private region in the tracee via remote `mmap(2)` (nr=9).
    pub fn remote_mmap(&mut self, len: usize, prot: u32) -> Result<u64> {
        let ret = self.exec_remote_syscall(
            libc::SYS_mmap as u64,
            [
                0,
                len as u64,
                prot as u64,
                (libc::MAP_PRIVATE | libc::MAP_ANONYMOUS) as u64,
                u64::MAX, // fd = -1
                0,
            ],
        )?;
        let signed = ret as i64;
        if (-4095..0).contains(&signed) {
            bail!(
                "remote_mmap(len={len}, prot={prot:#x}) failed with errno {}",
                -signed
            );
        }
        Ok(ret)
    }

    /// Queries the tracee thread's kernel `clear_child_tid` pointer via
    /// `prctl(PR_GET_TID_ADDRESS, scratch_addr)` (Linux >= 3.5 with
    /// `CONFIG_CHECKPOINT_RESTORE`). Works across all glibc/musl versions
    /// regardless of `struct pthread` layout (`pd->tid` vs glibc 2.41+
    /// `pd->joinstate`).
    pub fn get_clear_child_tid(&mut self, scratch_addr: u64) -> Result<u64> {
        const PR_GET_TID_ADDRESS: u64 = 40;
        let ret = self.exec_remote_syscall(
            libc::SYS_prctl as u64,
            [PR_GET_TID_ADDRESS, scratch_addr, 0, 0, 0, 0],
        )?;
        let signed = ret as i64;
        if signed != 0 {
            bail!("prctl(PR_GET_TID_ADDRESS) failed with errno {}", -signed);
        }
        let mut buf = [0u8; 8];
        self.read_mem(scratch_addr, &mut buf)
            .context("read clear_child_tid from scratch page")?;
        Ok(u64::from_ne_bytes(buf))
    }

    /// Unmaps a region in the tracee via remote `munmap(2)` (nr=11).
    pub fn remote_munmap(&mut self, addr: u64, len: usize) -> Result<()> {
        let ret =
            self.exec_remote_syscall(libc::SYS_munmap as u64, [addr, len as u64, 0, 0, 0, 0])?;
        let signed = ret as i64;
        if signed != 0 {
            bail!(
                "remote_munmap(addr={addr:#x}, len={len}) failed with errno {}",
                -signed
            );
        }
        Ok(())
    }

    /// Injects and runs a position-independent parasite blob in the tracee:
    /// - Allocates 2 RWX pages: page 0 holds `blob`, page 1 holds `ParasiteOutput`
    ///   with stack growing downward from `page1 + 4096`.
    /// - Sets `rip = page0`, `rdi = page1`, `rsp = page1 + 4096`.
    /// - Continues until `SIGTRAP`, reads `ParasiteOutput`, restores original
    ///   registers, and unmaps the 2 pages.
    pub fn run_parasite(&mut self, blob: &[u8]) -> Result<ParasiteOutput> {
        if blob.is_empty() {
            bail!("parasite blob is empty");
        }
        if blob.len() > PAGE_SIZE {
            bail!(
                "parasite blob exceeds single page ({} > {PAGE_SIZE})",
                blob.len()
            );
        }

        let orig_regs = self.get_regs()?;
        let orig_xstate = self.get_xstate()?;
        let rwx = (libc::PROT_READ | libc::PROT_WRITE | libc::PROT_EXEC) as u32;
        let region = self.remote_mmap(PAGE_SIZE * 2, rwx)?;
        let page0 = region;
        let page1 = region + PAGE_SIZE as u64;

        let res = (|| -> Result<ParasiteOutput> {
            self.write_mem(page0, blob)
                .context("write parasite blob to page0")?;

            let mut pregs = orig_regs;
            pregs.orig_rax = u64::MAX;
            pregs.rax = 0;
            pregs.rip = page0;
            pregs.rdi = page1;
            pregs.rsp = page1 + PAGE_SIZE as u64;
            self.set_regs(&pregs).context("set parasite entry regs")?;

            self.cont(0)?;
            self.wait_for_trap()?;

            let mut out_bytes = [0u8; size_of::<ParasiteOutput>()];
            self.read_mem(page1, &mut out_bytes)
                .context("read ParasiteOutput from page1")?;
            // Safety: ParasiteOutput is #[repr(C)] plain-old-data integers/arrays.
            let output: ParasiteOutput =
                unsafe { core::ptr::read_unaligned(out_bytes.as_ptr().cast::<ParasiteOutput>()) };
            Ok(output)
        })();

        // Restore orig_regs FIRST so remote_munmap injects its stub at orig_regs.rip
        // rather than inside the parasite page being unmapped.
        let _ = self.set_regs(&orig_regs);
        let unmap_res = self.remote_munmap(region, PAGE_SIZE * 2);
        // Preserve orig_regs (including any pending -ERESTART* return code):
        // the read-only parasite and mmap/munmap do not clobber the kernel's
        // restart_block, so keeping orig_rax/rax lets the live tracee transparently
        // restart nanosleep/clock_nanosleep/etc. on PTRACE_DETACH instead of
        // receiving a spurious -EINTR (which causes busybox sleep to exit 0).
        // `restore.rs::sanitize_erestart` still converts -ERESTART* to -EINTR
        // for newly forked restored processes that lack the original restart_block.
        let restore_res = self.set_regs(&orig_regs);
        let restore_xstate = self.set_xstate(&orig_xstate);
        unmap_res.context("munmap parasite pages")?;
        restore_res.context("restore original regs after parasite")?;
        restore_xstate.context("restore original xstate after parasite")?;

        res
    }
}

impl Drop for SeizedProcess {
    fn drop(&mut self) {
        let _ = self.detach_inner();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::abi::PARASITE_MAGIC;
    use std::io::Write;

    /// Forks a child that signals readiness via a pipe and pauses until detached/killed.
    fn spawn_paused_child() -> i32 {
        let mut fds = [0i32; 2];
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);

        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork failed");

        if pid == 0 {
            unsafe {
                libc::close(fds[0]);
                // Allow parent to ptrace-seize us under Yama ptrace_scope=1.
                libc::prctl(libc::PR_SET_PTRACER, libc::PR_SET_PTRACER_ANY, 0, 0, 0);
                let byte = 1u8;
                libc::write(fds[1], &byte as *const u8 as *const libc::c_void, 1);
                libc::close(fds[1]);
                loop {
                    libc::pause();
                }
            }
        }

        unsafe { libc::close(fds[1]) };
        let mut ready = [0u8; 1];
        let n = unsafe { libc::read(fds[0], ready.as_mut_ptr() as *mut libc::c_void, 1) };
        unsafe { libc::close(fds[0]) };
        assert_eq!(n, 1, "child failed to signal ready");
        pid
    }

    fn kill_and_reap(pid: i32) {
        unsafe {
            libc::kill(pid, libc::SIGKILL);
            let mut status = 0i32;
            libc::waitpid(pid, &mut status, 0);
        }
    }

    #[test]
    fn live_seize_regs_xstate_and_remote_mmap_munmap() {
        let pid = spawn_paused_child();
        let mut seized = SeizedProcess::seize(pid).expect("PTRACE_SEIZE child");

        let regs = seized.get_regs().expect("get_regs");
        assert_ne!(regs.rip, 0);
        assert_ne!(regs.rsp, 0);

        let xstate = seized.get_xstate().expect("get_xstate");
        assert!(!xstate.is_empty());
        assert!(xstate.len() <= MAX_XSTATE_LEN);

        let rw = (libc::PROT_READ | libc::PROT_WRITE) as u32;
        let addr = seized.remote_mmap(PAGE_SIZE * 2, rw).expect("remote_mmap");
        assert_eq!(addr % PAGE_SIZE as u64, 0);

        // Verify read/write via process_vm_writev/readv.
        let payload = b"phantom-fragment-ptrace-mem-test";
        seized.write_mem(addr, payload).expect("write_mem");
        let mut readback = vec![0u8; payload.len()];
        seized.read_mem(addr, &mut readback).expect("read_mem");
        assert_eq!(&readback, payload);

        seized
            .remote_munmap(addr, PAGE_SIZE * 2)
            .expect("remote_munmap");

        // Ensure original registers were preserved cleanly.
        let regs_after = seized.get_regs().expect("get_regs after");
        assert_eq!(regs_after.rip, regs.rip);
        assert_eq!(regs_after.rsp, regs.rsp);
        assert_eq!(regs_after.rax, regs.rax);

        seized.detach().expect("detach");
        kill_and_reap(pid);
    }

    #[test]
    fn live_run_parasite_minimal_blob() {
        let pid = spawn_paused_child();
        let mut seized = SeizedProcess::seize(pid).expect("PTRACE_SEIZE child");

        // Minimal x86_64 parasite blob:
        //   movabs rax, PARASITE_MAGIC
        //   mov [rdi], rax
        //   mov dword ptr [rdi+8], 0
        //   mov dword ptr [rdi+12], 0
        //   int3
        let mut blob = Vec::new();
        blob.extend_from_slice(&[0x48, 0xb8]);
        blob.extend_from_slice(&PARASITE_MAGIC.to_le_bytes());
        blob.extend_from_slice(&[0x48, 0x89, 0x07]); // mov [rdi], rax
        blob.extend_from_slice(&[0xc7, 0x47, 0x08, 0x00, 0x00, 0x00, 0x00]); // status = 0
        blob.extend_from_slice(&[0xc7, 0x47, 0x0c, 0x00, 0x00, 0x00, 0x00]); // sig_count = 0
        blob.push(0xcc); // int3
        let _ = std::io::stdout().flush();

        let output = seized.run_parasite(&blob).expect("run_parasite");
        assert_eq!(output.magic, PARASITE_MAGIC);
        assert_eq!(output.status, 0);
        assert_eq!(output.sig_count, 0);

        seized.detach().expect("detach");
        kill_and_reap(pid);
    }

    #[test]
    fn erestart_codes_exclude_enoioctlcmd() {
        for code in [-512, -513, -514, -516] {
            assert!(
                is_erestart(code),
                "expected {code} to be treated as ERESTART*"
            );
        }
        for code in [-515, -511, -517, 0, -libc::EINTR as i64] {
            assert!(
                !is_erestart(code),
                "expected {code} NOT to be treated as ERESTART*"
            );
        }
    }

    #[test]
    fn live_run_parasite_preserves_nanosleep_without_eintr() {
        let mut ready_fds = [0i32; 2];
        let mut result_fds = [0i32; 2];
        assert_eq!(unsafe { libc::pipe(ready_fds.as_mut_ptr()) }, 0);
        assert_eq!(unsafe { libc::pipe(result_fds.as_mut_ptr()) }, 0);

        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork failed");

        if pid == 0 {
            unsafe {
                libc::close(ready_fds[0]);
                libc::close(result_fds[0]);
                libc::prctl(libc::PR_SET_PTRACER, libc::PR_SET_PTRACER_ANY, 0, 0, 0);
                let byte = 1u8;
                libc::write(ready_fds[1], &byte as *const u8 as *const libc::c_void, 1);
                libc::close(ready_fds[1]);

                let req = libc::timespec {
                    tv_sec: 1,
                    tv_nsec: 0,
                };
                let mut rem = libc::timespec {
                    tv_sec: 0,
                    tv_nsec: 0,
                };
                let rc = libc::nanosleep(&req, &mut rem);
                let err = if rc == 0 {
                    0i32
                } else {
                    *libc::__errno_location()
                };
                let payload = err.to_ne_bytes();
                libc::write(
                    result_fds[1],
                    payload.as_ptr() as *const libc::c_void,
                    payload.len(),
                );
                libc::close(result_fds[1]);
                libc::_exit(0);
            }
        }

        unsafe {
            libc::close(ready_fds[1]);
            libc::close(result_fds[1]);
        }
        let mut ready = [0u8; 1];
        assert_eq!(
            unsafe { libc::read(ready_fds[0], ready.as_mut_ptr() as *mut libc::c_void, 1) },
            1
        );
        unsafe { libc::close(ready_fds[0]) };

        // Give the child a moment to enter nanosleep(1s).
        std::thread::sleep(std::time::Duration::from_millis(100));

        let mut seized = SeizedProcess::seize(pid).expect("PTRACE_SEIZE sleeping child");
        let orig_regs = seized.get_regs().expect("get_regs");
        let mut blob = Vec::new();
        blob.extend_from_slice(&[0x48, 0xb8]);
        blob.extend_from_slice(&PARASITE_MAGIC.to_le_bytes());
        blob.extend_from_slice(&[0x48, 0x89, 0x07]); // mov [rdi], rax
        blob.extend_from_slice(&[0xc7, 0x47, 0x08, 0x00, 0x00, 0x00, 0x00]); // status = 0
        blob.extend_from_slice(&[0xc7, 0x47, 0x0c, 0x00, 0x00, 0x00, 0x00]); // sig_count = 0
        blob.push(0xcc); // int3

        let output = seized.run_parasite(&blob).expect("run_parasite");
        assert_eq!(output.magic, PARASITE_MAGIC);

        let regs_after = seized.get_regs().expect("get_regs after");
        assert_eq!(regs_after.orig_rax, orig_regs.orig_rax);
        assert_eq!(regs_after.rax, orig_regs.rax);

        seized.detach().expect("detach");

        let mut err_buf = [0u8; 4];
        let n = unsafe { libc::read(result_fds[0], err_buf.as_mut_ptr() as *mut libc::c_void, 4) };
        unsafe {
            libc::close(result_fds[0]);
            let mut status = 0i32;
            libc::waitpid(pid, &mut status, 0);
        }
        assert_eq!(n, 4, "expected child to report nanosleep errno");
        let child_errno = i32::from_ne_bytes(err_buf);
        assert_eq!(
            child_errno, 0,
            "nanosleep should restart cleanly after parasite detach, not fail with errno {child_errno}"
        );
    }
}
