//! Host-side rootless process restorer (x86_64 Linux, zero CRIU).
//!
//! Forks a fresh child process via raw `SYS_fork`, restores regular and special
//! file descriptors (`memfd`, unlinked `(deleted)` files, self-paired pipes, and
//! optional stdio/PTY overrides), maps a non-colliding trampoline containing
//! `RESTORER_BLOB` + `RestorerArgs` + stack + `sigframe_scratch`, unregisters
//! glibc's `rseq` area, and jumps into `RESTORER_BLOB` (`_start`) which restores
//! all VMAs, pages, signals, TLS, and executes `rt_sigreturn`.

use crate::RESTORER_BLOB;
use crate::abi::{
    RESTORER_MAGIC, RestorerArgs, RestorerPageRun, RestorerThread, RestorerUnmap, RestorerVma,
    VMA_FLAG_FILE, VMA_FLAG_VDSO, VMA_FLAG_VVAR,
};
use crate::bundle::{
    FDS_DIR, PAGES_FILE, ProcessSnapshot, SavedFdPayload, current_kernel_release,
    load_bundle_resolved,
};
use crate::procfs::{VmaKind, parse_maps_self};
use anyhow::{Context, Result, bail};
use std::collections::BTreeMap;
use std::ffi::CString;
use std::fs;
use std::mem::{align_of, size_of};
use std::os::fd::FromRawFd;
use std::path::Path;

const PAGE_SIZE: u64 = 4096;
/// High user-space search ceiling (below typical stack/vDSO).
const TRAMPOLINE_SEARCH_START: u64 = 0x0000_6f00_0000_0000;
const TRAMPOLINE_SEARCH_STEP: u64 = 0x0000_0001_0000_0000; // 4 GiB steps

/// Optional configuration for [`restore_bundle_with_options`].
#[derive(Clone, Debug, Default)]
pub struct RestoreOptions {
    /// Override target FDs `0`, `1`, `2` (e.g., to attach a fresh PTY slave on session restore).
    pub stdio_fds: Option<(i32, i32, i32)>,
    /// Skip the `uname -r` kernel release compatibility check (unsafe across different kernels).
    pub ignore_kernel_mismatch: bool,
    /// Unshare a fresh rootless `CLONE_NEWUSER | CLONE_NEWPID` namespace before
    /// forking the restored process so it runs inside an isolated PID namespace.
    pub use_user_pid_ns: bool,
    /// Optional target PID (> 1) to preserve inside the fresh PID namespace via
    /// `/proc/sys/kernel/ns_last_pid` (implies `use_user_pid_ns = true`).
    pub preserve_pid: Option<i32>,
}

/// Unregisters glibc's restartable sequence (`rseq`) area in the child before
/// the restorer unmaps the child's original TLS, preventing the kernel's
/// `rseq_handle_notify_resume` from raising `SIGSEGV (SI_KERNEL)` on syscall exit.
fn unregister_glibc_rseq() {
    unsafe extern "C" {
        static __rseq_offset: isize;
        static __rseq_size: u32;
    }
    const SYS_ARCH_PRCTL: libc::c_long = 158;
    const ARCH_GET_FS: libc::c_ulong = 0x1003;
    const SYS_RSEQ: libc::c_long = 334;
    const RSEQ_FLAG_UNREGISTER: libc::c_int = 1;
    const GLIBC_X86_64_RSEQ_SIG: u32 = 0x5305_3053;

    let mut fs_base: u64 = 0;
    unsafe {
        if libc::syscall(SYS_ARCH_PRCTL, ARCH_GET_FS, &raw mut fs_base) != 0 {
            return;
        }
        let off = __rseq_offset;
        let sz = __rseq_size;
        if sz == 0 {
            return;
        }
        let reg_sz = if sz < 32 { 32u32 } else { sz };
        let rseq_addr = fs_base.wrapping_add_signed(off as i64);
        let _ = libc::syscall(
            SYS_RSEQ,
            rseq_addr as usize,
            reg_sz as usize,
            RSEQ_FLAG_UNREGISTER,
            GLIBC_X86_64_RSEQ_SIG,
        );
    }
}

fn align_up(val: u64, align: u64) -> u64 {
    (val + align - 1) & !(align - 1)
}

/// Finds a `size`-byte virtual address range that does not overlap any saved
/// VMA or any current VMA of the restoring child.
fn find_trampoline_addr(
    size: u64,
    saved_vmas: &[RestorerVma],
    cur_maps: &[crate::procfs::MapEntry],
) -> Result<u64> {
    let mut cand = TRAMPOLINE_SEARCH_START;
    for _ in 0..256 {
        let cand_end = cand + size;
        let overlaps_saved = saved_vmas
            .iter()
            .any(|v| v.start < cand_end && (v.start + v.len) > cand);
        let overlaps_cur = cur_maps.iter().any(|m| m.start < cand_end && m.end > cand);
        if !overlaps_saved && !overlaps_cur {
            return Ok(cand);
        }
        cand = cand.saturating_sub(TRAMPOLINE_SEARCH_STEP);
        if cand < 0x0000_1000_0000_0000 {
            break;
        }
    }
    bail!("could not find non-colliding trampoline address for {size} bytes");
}

/// Relocates an open FD above `min_fd` (with `O_CLOEXEC`) so it does not
/// collide with target process FD numbers `0..min_fd`.
fn move_fd_high(fd: i32, min_fd: i32) -> Result<i32> {
    use nix::fcntl::{FcntlArg, fcntl};
    let borrowed = unsafe { std::os::fd::BorrowedFd::borrow_raw(fd) };
    let new_fd = fcntl(borrowed, FcntlArg::F_DUPFD_CLOEXEC(min_fd))
        .with_context(|| format!("fcntl(F_DUPFD_CLOEXEC, {fd} -> >={min_fd}) failed"))?;
    let _ = nix::unistd::close(fd);
    Ok(new_fd)
}

fn dup_to_exact_fd(src_fd: i32, target_fd: i32, cloexec: bool) -> Result<()> {
    use nix::fcntl::{FcntlArg, FdFlag, fcntl};
    if src_fd != target_fd {
        let mut target_owned = unsafe { std::os::fd::OwnedFd::from_raw_fd(target_fd) };
        let src_borrowed = unsafe { std::os::fd::BorrowedFd::borrow_raw(src_fd) };
        let res = nix::unistd::dup2(src_borrowed, &mut target_owned);
        let _ = std::os::fd::IntoRawFd::into_raw_fd(target_owned);
        let _ = nix::unistd::close(src_fd);
        res.with_context(|| format!("dup2({src_fd}, {target_fd}) failed"))?;
    }
    if cloexec {
        let target_borrowed = unsafe { std::os::fd::BorrowedFd::borrow_raw(target_fd) };
        let _ = fcntl(target_borrowed, FcntlArg::F_SETFD(FdFlag::FD_CLOEXEC));
    }
    Ok(())
}

fn write_all_fd(fd: i32, data: &[u8]) -> Result<()> {
    let borrowed = unsafe { std::os::fd::BorrowedFd::borrow_raw(fd) };
    let mut off = 0usize;
    while off < data.len() {
        match nix::unistd::write(borrowed, &data[off..]) {
            Ok(n) => off += n,
            Err(nix::errno::Errno::EINTR) => continue,
            Err(err) => bail!("write to fd {fd} failed: {err}"),
        }
    }
    Ok(())
}

/// Restores a single-process checkpoint bundle from `bundle_dir` into a newly
/// forked child process and returns the restored child's PID.
pub fn restore_bundle(bundle_dir: &Path) -> Result<i32> {
    restore_bundle_with_options(bundle_dir, &RestoreOptions::default())
}

/// Restores a checkpoint bundle with explicit [`RestoreOptions`] (e.g. PTY stdio binding).
pub fn restore_bundle_with_options(bundle_dir: &Path, opts: &RestoreOptions) -> Result<i32> {
    let loaded = load_bundle_resolved(bundle_dir).context("load checkpoint bundle")?;
    let resolved_pages_opt: Option<&[u8]> = if loaded.manifest.parent_bundle.is_some() {
        Some(&loaded.pages)
    } else {
        None
    };

    if !opts.ignore_kernel_mismatch && !loaded.manifest.kernel_release.is_empty() {
        let cur_kernel = current_kernel_release();
        if cur_kernel != loaded.manifest.kernel_release {
            bail!(
                "kernel release mismatch (vDSO ABI): checkpoint was taken on '{}', current kernel is '{}'",
                loaded.manifest.kernel_release,
                cur_kernel
            );
        }
    }

    let pages_path = bundle_dir.join(PAGES_FILE);
    let pages_cstr =
        CString::new(pages_path.to_string_lossy().as_bytes()).context("pages.img CString")?;
    let cwd_cstr = CString::new(loaded.snapshot.cwd.as_bytes()).context("cwd CString")?;

    // Pre-load any special FD blobs before forking so child setup is minimal and deterministic.
    let fds_dir = bundle_dir.join(FDS_DIR);
    let mut fd_blobs = BTreeMap::<String, Vec<u8>>::new();
    for payload in loaded.snapshot.special_fds.values() {
        let mut names: Vec<&str> = Vec::new();
        match payload {
            SavedFdPayload::DeletedFile { filename } => names.push(filename.as_str()),
            SavedFdPayload::Memfd { filename, .. } => names.push(filename.as_str()),
            SavedFdPayload::Pipe { filename, .. } => {
                if let Some(n) = filename.as_deref() {
                    names.push(n);
                }
            }
            SavedFdPayload::UnixSocketPair { recv_blob, .. } => {
                if let Some(n) = recv_blob.as_deref() {
                    names.push(n);
                }
            }
            SavedFdPayload::TcpRepairSocket {
                recv_blob,
                send_blob,
                ..
            } => {
                if let Some(n) = recv_blob.as_deref() {
                    names.push(n);
                }
                if let Some(n) = send_blob.as_deref() {
                    names.push(n);
                }
            }
            SavedFdPayload::EventFd { .. }
            | SavedFdPayload::TimerFd { .. }
            | SavedFdPayload::Epoll { .. }
            | SavedFdPayload::ListeningSocket { .. }
            | SavedFdPayload::Tty(_) => {}
        }
        for name in names {
            if !fd_blobs.contains_key(name) {
                let data = fs::read(fds_dir.join(name))
                    .with_context(|| format!("read special FD blob {name}"))?;
                fd_blobs.insert(name.to_string(), data);
            }
        }
    }

    // Use raw SYS_fork so glibc's fork() wrapper does not re-register rseq in the child.
    let pid = unsafe { libc::syscall(libc::SYS_fork) as i32 };
    if pid < 0 {
        bail!(
            "fork for restore failed: {}",
            std::io::Error::last_os_error()
        );
    }
    if pid > 0 {
        return Ok(pid);
    }

    // If user+PID namespace or PID preservation is requested, enter the namespace
    // inside this child (never mutating the caller's own namespaces), fork a PID 1
    // init helper, optionally set ns_last_pid, and fork the restored workload.
    if opts.use_user_pid_ns || opts.preserve_pid.is_some() {
        if let Err(e) = crate::ns::enter_rootless_user_pid_ns(true) {
            let msg = format!(
                "checkpoint-rs enter_rootless_user_pid_ns failed: {e:#}
"
            );
            unsafe {
                libc::write(2, msg.as_ptr().cast(), msg.len());
                libc::_exit(98);
            }
        }
        let ns_init = unsafe { libc::syscall(libc::SYS_fork) as i32 };
        if ns_init < 0 {
            unsafe { libc::_exit(98) };
        }
        if ns_init > 0 {
            // Outer wrapper waits for PID 1 helper and mirrors its exit status.
            let mut st = 0i32;
            unsafe { libc::waitpid(ns_init, &mut st, 0) };
            let code = if libc::WIFEXITED(st) {
                libc::WEXITSTATUS(st)
            } else {
                128 + libc::WTERMSIG(st)
            };
            unsafe { libc::_exit(code) };
        }
        // Inside PID 1 of the new PID namespace:
        if let Some(target_pid) = opts.preserve_pid {
            if let Err(e) = crate::ns::set_ns_last_pid(target_pid) {
                let msg = format!(
                    "checkpoint-rs set_ns_last_pid({target_pid}) failed: {e:#}
"
                );
                unsafe {
                    libc::write(2, msg.as_ptr().cast(), msg.len());
                    libc::_exit(97);
                }
            }
            let target_child = unsafe { libc::syscall(libc::SYS_fork) as i32 };
            if target_child < 0 {
                unsafe { libc::_exit(97) };
            }
            if target_child > 0 {
                let mut st = 0i32;
                unsafe { libc::waitpid(target_child, &mut st, 0) };
                let code = if libc::WIFEXITED(st) {
                    libc::WEXITSTATUS(st)
                } else {
                    128 + libc::WTERMSIG(st)
                };
                unsafe { libc::_exit(code) };
            }
        }
    }

    let res = restore_in_child(
        &loaded.snapshot,
        &pages_cstr,
        resolved_pages_opt,
        &cwd_cstr,
        &fd_blobs,
        opts,
    );
    if let Err(e) = res {
        let msg = format!("checkpoint-rs restore_in_child failed: {e:#}\n");
        unsafe {
            libc::write(2, msg.as_ptr().cast(), msg.len());
            libc::_exit(99);
        }
    }
    unreachable!();
}

fn restore_in_child(
    snap: &ProcessSnapshot,
    pages_cstr: &CString,
    resolved_pages: Option<&[u8]>,
    cwd_cstr: &CString,
    fd_blobs: &BTreeMap<String, Vec<u8>>,
    opts: &RestoreOptions,
) -> Result<()> {
    // 1. Restore working directory.
    let _ = nix::unistd::chdir(cwd_cstr.as_c_str());

    // Optional stdio/PTY rebinding for session restore.
    if let Some((in_fd, out_fd, err_fd)) = opts.stdio_fds {
        unsafe {
            if in_fd != 0 {
                libc::dup2(in_fd, 0);
            }
            if out_fd != 1 {
                libc::dup2(out_fd, 1);
            }
            if err_fd != 2 {
                libc::dup2(err_fd, 2);
            }
        }
    }
    for fd_num in 0..=2 {
        if let Some(SavedFdPayload::Tty(tty_state)) = snap.special_fds.get(&fd_num) {
            crate::net::apply_tty_state(fd_num, tty_state);
        }
    }

    // Determine a safe high FD floor for temporary restorer FDs (pages.img + VMA backing files).
    let max_target_fd = snap.fds.iter().map(|f| f.fd).max().unwrap_or(2).max(2);
    let high_fd_base = (max_target_fd + 32).max(128);

    // 2. Open pages.img (or materialize resolved delta pages in an anonymous memfd) at a high FD.
    let raw_pages_fd = if let Some(flat_pages) = resolved_pages {
        let cname = CString::new("pf_resolved_pages").unwrap();
        let mfd = unsafe { libc::memfd_create(cname.as_ptr(), libc::MFD_CLOEXEC) };
        if mfd < 0 {
            bail!(
                "memfd_create for resolved pages failed: {}",
                std::io::Error::last_os_error()
            );
        }
        write_all_fd(mfd, flat_pages)?;
        unsafe { libc::lseek(mfd, 0, libc::SEEK_SET) };
        mfd
    } else {
        let fd = unsafe { libc::open(pages_cstr.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
        if fd < 0 {
            bail!("open pages.img failed: {}", std::io::Error::last_os_error());
        }
        fd
    };
    let pages_fd = move_fd_high(raw_pages_fd, high_fd_base)?;

    // 3. Open backing files for file-backed VMAs at high FDs.
    let mut vmas = snap.vmas.clone();
    let mut close_fds = Vec::<i32>::new();
    for (idx, vma) in vmas.iter_mut().enumerate() {
        if (vma.flags & VMA_FLAG_FILE) != 0
            && let Some(Some(path_str)) = snap.vma_paths.get(idx)
        {
            let cpath = CString::new(path_str.as_bytes())
                .with_context(|| format!("VMA path CString: {path_str}"))?;
            let raw_fd = unsafe { libc::open(cpath.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
            if raw_fd < 0 {
                bail!(
                    "open backing VMA file {path_str} failed: {}",
                    std::io::Error::last_os_error()
                );
            }
            let high_fd = move_fd_high(raw_fd, high_fd_base)?;
            vma.file_fd = high_fd;
            close_fds.push(high_fd);
        }
    }

    // 4a. Restore self-paired pipes first (grouped by inode).
    type PipeGroup<'a> = (Option<i32>, Option<i32>, Option<&'a str>);
    let mut pipe_groups: BTreeMap<u64, PipeGroup<'_>> = BTreeMap::new();
    for (&fd_num, payload) in &snap.special_fds {
        if let SavedFdPayload::Pipe {
            inode,
            is_write_end,
            filename,
        } = payload
        {
            let entry = pipe_groups.entry(*inode).or_insert((None, None, None));
            if *is_write_end {
                entry.1 = Some(fd_num);
            } else {
                entry.0 = Some(fd_num);
                if let Some(f) = filename.as_deref() {
                    entry.2 = Some(f);
                }
            }
        }
    }
    for (_inode, (r_fd_opt, w_fd_opt, blob_opt)) in pipe_groups {
        if let (Some(target_r), Some(target_w)) = (r_fd_opt, w_fd_opt) {
            let (pr, pw) =
                nix::unistd::pipe2(nix::fcntl::OFlag::empty()).context("pipe2 failed")?;
            // Move both ends above target range before dup2 so they don't clobber each other.
            let hi_r = move_fd_high(std::os::fd::IntoRawFd::into_raw_fd(pr), high_fd_base)?;
            let hi_w = move_fd_high(std::os::fd::IntoRawFd::into_raw_fd(pw), high_fd_base)?;
            if let Some(fname) = blob_opt
                && let Some(data) = fd_blobs.get(fname)
            {
                write_all_fd(hi_w, data)?;
            }
            let r_cloexec = snap
                .fds
                .iter()
                .find(|f| f.fd == target_r)
                .is_some_and(|f| (f.flags as i32 & libc::O_CLOEXEC) != 0);
            let w_cloexec = snap
                .fds
                .iter()
                .find(|f| f.fd == target_w)
                .is_some_and(|f| (f.flags as i32 & libc::O_CLOEXEC) != 0);
            dup_to_exact_fd(hi_r, target_r, r_cloexec)?;
            dup_to_exact_fd(hi_w, target_w, w_cloexec)?;
        }
    }

    // 4a-bis. Restore self-paired AF_UNIX socketpairs (grouped by pair_id).
    type UnixGroup<'a> = (
        Option<i32>,
        Option<i32>,
        i32,
        Option<&'a str>,
        Option<&'a str>,
    );
    let mut unix_groups: BTreeMap<u64, UnixGroup<'_>> = BTreeMap::new();
    for (&fd_num, payload) in &snap.special_fds {
        if let SavedFdPayload::UnixSocketPair {
            pair_id,
            sock_type,
            end_index,
            recv_blob,
        } = payload
        {
            let entry = unix_groups
                .entry(*pair_id)
                .or_insert((None, None, *sock_type, None, None));
            entry.2 = *sock_type;
            if *end_index == 0 {
                entry.0 = Some(fd_num);
                entry.3 = recv_blob.as_deref();
            } else {
                entry.1 = Some(fd_num);
                entry.4 = recv_blob.as_deref();
            }
        }
    }
    for (_pair_id, (fd0_opt, fd1_opt, sock_type, blob0_opt, blob1_opt)) in unix_groups {
        if let (Some(target0), Some(target1)) = (fd0_opt, fd1_opt) {
            let mut sv = [0i32; 2];
            if unsafe { libc::socketpair(libc::AF_UNIX, sock_type, 0, sv.as_mut_ptr()) } != 0 {
                bail!(
                    "socketpair(AF_UNIX) failed: {}",
                    std::io::Error::last_os_error()
                );
            }
            let hi0 = move_fd_high(sv[0], high_fd_base)?;
            let hi1 = move_fd_high(sv[1], high_fd_base)?;
            // Bytes queued for reading on end0 must be written into end1 (and vice versa).
            if let Some(fname) = blob0_opt
                && let Some(data) = fd_blobs.get(fname)
            {
                crate::net::inject_unix_queue(hi1, sock_type, data)?;
            }
            if let Some(fname) = blob1_opt
                && let Some(data) = fd_blobs.get(fname)
            {
                crate::net::inject_unix_queue(hi0, sock_type, data)?;
            }
            let c0 = snap
                .fds
                .iter()
                .find(|f| f.fd == target0)
                .is_some_and(|f| (f.flags as i32 & libc::O_CLOEXEC) != 0);
            let c1 = snap
                .fds
                .iter()
                .find(|f| f.fd == target1)
                .is_some_and(|f| (f.flags as i32 & libc::O_CLOEXEC) != 0);
            dup_to_exact_fd(hi0, target0, c0)?;
            dup_to_exact_fd(hi1, target1, c1)?;
        }
    }

    // 4b. Restore regular files, memfds, and unlinked (deleted) files (fd >= 3).
    for fd_info in &snap.fds {
        if fd_info.fd <= 2 {
            continue;
        }
        let cloexec = (fd_info.flags as i32 & libc::O_CLOEXEC) != 0;

        if let Some(special) = snap.special_fds.get(&fd_info.fd) {
            match special {
                SavedFdPayload::Pipe { .. } => continue, // already restored above
                SavedFdPayload::Memfd { name, filename } => {
                    let cname = CString::new(name.as_bytes())
                        .unwrap_or_else(|_| CString::new("restored").unwrap());
                    let raw_fd = unsafe { libc::memfd_create(cname.as_ptr(), 0) };
                    if raw_fd < 0 {
                        bail!("memfd_create failed: {}", std::io::Error::last_os_error());
                    }
                    if let Some(data) = fd_blobs.get(filename) {
                        write_all_fd(raw_fd, data)?;
                    }
                    unsafe {
                        libc::lseek(raw_fd, fd_info.pos as libc::off_t, libc::SEEK_SET);
                    }
                    dup_to_exact_fd(raw_fd, fd_info.fd, cloexec)?;
                }
                SavedFdPayload::DeletedFile { filename } => {
                    let tmp_path =
                        format!("/tmp/.pf_cr_deleted_{}_{}", std::process::id(), fd_info.fd);
                    let cpath = CString::new(tmp_path.as_bytes()).unwrap();
                    let raw_fd = unsafe {
                        libc::open(
                            cpath.as_ptr(),
                            libc::O_RDWR | libc::O_CREAT | libc::O_TRUNC,
                            0o600,
                        )
                    };
                    if raw_fd < 0 {
                        bail!(
                            "create temp for deleted fd failed: {}",
                            std::io::Error::last_os_error()
                        );
                    }
                    unsafe {
                        libc::unlink(cpath.as_ptr());
                    }
                    if let Some(data) = fd_blobs.get(filename) {
                        write_all_fd(raw_fd, data)?;
                    }
                    unsafe {
                        libc::lseek(raw_fd, fd_info.pos as libc::off_t, libc::SEEK_SET);
                    }
                    dup_to_exact_fd(raw_fd, fd_info.fd, cloexec)?;
                }
                SavedFdPayload::EventFd { counter, flags } => {
                    let mut efd_flags = 0i32;
                    if (*flags & libc::O_NONBLOCK as u32) != 0 {
                        efd_flags |= libc::EFD_NONBLOCK;
                    }
                    if (*flags & libc::O_CLOEXEC as u32) != 0 {
                        efd_flags |= libc::EFD_CLOEXEC;
                    }
                    let raw_fd = unsafe { libc::eventfd(*counter as u32, efd_flags) };
                    if raw_fd < 0 {
                        bail!("eventfd failed: {}", std::io::Error::last_os_error());
                    }
                    // If counter exceeded u32::MAX, write the remainder.
                    if *counter > u32::MAX as u64 {
                        let rem = (*counter - u32::MAX as u64).to_ne_bytes();
                        let _ = write_all_fd(raw_fd, &rem);
                    }
                    dup_to_exact_fd(raw_fd, fd_info.fd, cloexec)?;
                }
                SavedFdPayload::TimerFd {
                    clock_id,
                    flags,
                    interval_sec,
                    interval_nsec,
                    value_sec,
                    value_nsec,
                } => {
                    let mut tfd_flags = 0i32;
                    if (*flags & libc::O_NONBLOCK as u32) != 0 {
                        tfd_flags |= libc::TFD_NONBLOCK;
                    }
                    if (*flags & libc::O_CLOEXEC as u32) != 0 {
                        tfd_flags |= libc::TFD_CLOEXEC;
                    }
                    let raw_fd = unsafe { libc::timerfd_create(*clock_id, tfd_flags) };
                    if raw_fd < 0 {
                        bail!("timerfd_create failed: {}", std::io::Error::last_os_error());
                    }
                    let spec = libc::itimerspec {
                        it_interval: libc::timespec {
                            tv_sec: *interval_sec,
                            tv_nsec: *interval_nsec,
                        },
                        it_value: libc::timespec {
                            tv_sec: *value_sec,
                            tv_nsec: *value_nsec,
                        },
                    };
                    if *value_sec != 0
                        || *value_nsec != 0
                        || *interval_sec != 0
                        || *interval_nsec != 0
                    {
                        let rc = unsafe {
                            libc::timerfd_settime(raw_fd, 0, &spec, std::ptr::null_mut())
                        };
                        if rc < 0 {
                            unsafe { libc::close(raw_fd) };
                            bail!(
                                "timerfd_settime failed: {}",
                                std::io::Error::last_os_error()
                            );
                        }
                    }
                    dup_to_exact_fd(raw_fd, fd_info.fd, cloexec)?;
                }
                SavedFdPayload::Epoll { .. } => {
                    let raw_fd = unsafe { libc::epoll_create1(0) };
                    if raw_fd < 0 {
                        bail!("epoll_create1 failed: {}", std::io::Error::last_os_error());
                    }
                    dup_to_exact_fd(raw_fd, fd_info.fd, cloexec)?;
                }
                SavedFdPayload::UnixSocketPair { .. } => continue, // already restored above
                SavedFdPayload::ListeningSocket {
                    domain,
                    sock_type,
                    protocol,
                    addr,
                    port,
                    backlog,
                    reuse_addr,
                } => {
                    let raw_fd = crate::net::restore_listening_socket(
                        *domain,
                        *sock_type,
                        *protocol,
                        addr,
                        *port,
                        *backlog,
                        *reuse_addr,
                    )?;
                    dup_to_exact_fd(raw_fd, fd_info.fd, cloexec)?;
                }
                SavedFdPayload::TcpRepairSocket {
                    domain,
                    local_addr,
                    local_port,
                    remote_addr,
                    remote_port,
                    recv_seq,
                    send_seq,
                    recv_blob,
                    send_blob,
                } => {
                    let rdata = recv_blob
                        .as_deref()
                        .and_then(|n| fd_blobs.get(n))
                        .map(Vec::as_slice);
                    let sdata = send_blob
                        .as_deref()
                        .and_then(|n| fd_blobs.get(n))
                        .map(Vec::as_slice);
                    let raw_fd = crate::net::restore_tcp_repair_socket(
                        *domain,
                        local_addr,
                        *local_port,
                        remote_addr,
                        *remote_port,
                        *recv_seq,
                        *send_seq,
                        rdata,
                        sdata,
                    )?;
                    dup_to_exact_fd(raw_fd, fd_info.fd, cloexec)?;
                }
                SavedFdPayload::Tty(tty_state) => {
                    crate::net::apply_tty_state(fd_info.fd, tty_state);
                }
            }
            continue;
        }

        if !fd_info.target.starts_with('/') || fd_info.target.ends_with(" (deleted)") {
            continue;
        }
        let Ok(cpath) = CString::new(fd_info.target.as_bytes()) else {
            continue;
        };
        let accmode = (fd_info.flags as i32) & libc::O_ACCMODE;
        let open_flags = accmode | ((fd_info.flags as i32) & libc::O_APPEND);
        let raw_fd = unsafe { libc::open(cpath.as_ptr(), open_flags, 0o666) };
        if raw_fd < 0 {
            continue;
        }
        dup_to_exact_fd(raw_fd, fd_info.fd, cloexec)?;
        if fd_info.pos > 0 {
            unsafe {
                libc::lseek(fd_info.fd, fd_info.pos as libc::off_t, libc::SEEK_SET);
            }
        }
    }

    // 4c. Populate epoll interest lists now that all target FDs are at their original numbers.
    for (&ep_fd, payload) in &snap.special_fds {
        if let SavedFdPayload::Epoll { entries } = payload {
            for entry in entries {
                let mut ev = libc::epoll_event {
                    events: entry.events,
                    u64: entry.data,
                };
                unsafe {
                    let _ = libc::epoll_ctl(ep_fd, libc::EPOLL_CTL_ADD, entry.target_fd, &mut ev);
                }
            }
        }
    }

    // 5. Inspect our own current maps so we know what to unmap and where [vdso]/[vvar] live.
    let cur_maps = parse_maps_self().context("parse self maps before jump")?;

    let mut cur_vdso_addr = 0u64;
    let mut cur_vdso_len = 0u64;
    let mut cur_vvar_addr = 0u64;
    let mut cur_vvar_len = 0u64;
    let mut unmaps = Vec::<RestorerUnmap>::new();

    for m in &cur_maps {
        match m.kind {
            VmaKind::Vdso => {
                cur_vdso_addr = m.start;
                cur_vdso_len = m.end - m.start;
            }
            VmaKind::Vvar => {
                cur_vvar_addr = m.start;
                cur_vvar_len = m.end - m.start;
            }
            VmaKind::Vsyscall => {}
            _ => {
                unmaps.push(RestorerUnmap {
                    start: m.start,
                    len: m.end - m.start,
                });
            }
        }
    }

    let saved_vdso_addr = vmas
        .iter()
        .find(|v| (v.flags & VMA_FLAG_VDSO) != 0)
        .map(|v| v.start)
        .unwrap_or(0);
    let saved_vvar_addr = vmas
        .iter()
        .find(|v| (v.flags & VMA_FLAG_VVAR) != 0)
        .map(|v| v.start)
        .unwrap_or(0);

    // 6. Compute trampoline layout.
    let blob_region_len = align_up(RESTORER_BLOB.len() as u64, PAGE_SIZE);
    let args_off = blob_region_len;
    let unmaps_off = align_up(
        args_off + size_of::<RestorerArgs>() as u64,
        align_of::<RestorerUnmap>() as u64,
    );
    let vmas_off = align_up(
        unmaps_off + (unmaps.len() * size_of::<RestorerUnmap>()) as u64,
        align_of::<RestorerVma>() as u64,
    );
    let page_runs_off = align_up(
        vmas_off + (vmas.len() * size_of::<RestorerVma>()) as u64,
        align_of::<RestorerPageRun>() as u64,
    );
    let xstate_off = align_up(
        page_runs_off + (snap.page_runs.len() * size_of::<RestorerPageRun>()) as u64,
        64,
    );
    let close_fds_off = align_up(xstate_off + snap.xstate.len() as u64, 4);
    let sigframe_off = align_up(
        close_fds_off + (close_fds.len() * size_of::<i32>()) as u64,
        64,
    );
    let sigframe_size = align_up(64 + 968 + 64 + snap.xstate.len() as u64 + 64, 64);

    // Phase 2 multi-thread trampoline tail (barrier + RestorerThread[] + per-worker scratch/stack).
    let workers = if snap.threads.len() > 1 {
        &snap.threads[1..]
    } else {
        &[]
    };
    let worker_count = workers.len();
    let mut cursor = sigframe_off + sigframe_size;
    let barrier_off = if worker_count > 0 {
        let off = align_up(cursor, 64);
        cursor = off + 64;
        off
    } else {
        0
    };
    let workers_off = if worker_count > 0 {
        let off = align_up(cursor, align_of::<RestorerThread>() as u64);
        cursor = off + (worker_count * size_of::<RestorerThread>()) as u64;
        off
    } else {
        0
    };
    let worker_stack_size = PAGE_SIZE * 2;
    let mut worker_layouts: Vec<(u64, u64, u64)> = Vec::with_capacity(worker_count);
    for w in workers {
        let wx_off = align_up(cursor, 64);
        cursor = wx_off + w.xstate.len() as u64;
        let wsf_off = align_up(cursor, 64);
        let wsf_size = align_up(64 + 968 + 64 + w.xstate.len() as u64 + 64, 64);
        cursor = wsf_off + wsf_size;
        let wst_off = align_up(cursor, PAGE_SIZE);
        cursor = wst_off + worker_stack_size;
        worker_layouts.push((wx_off, wsf_off, wst_off));
    }

    let stack_bottom_off = align_up(cursor, PAGE_SIZE);
    let stack_size = PAGE_SIZE * 4;
    let total_tramp_len = stack_bottom_off + stack_size;

    let tramp_addr = find_trampoline_addr(total_tramp_len, &vmas, &cur_maps)?;

    let mapped = unsafe {
        libc::mmap(
            tramp_addr as *mut libc::c_void,
            total_tramp_len as usize,
            libc::PROT_READ | libc::PROT_WRITE | libc::PROT_EXEC,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_FIXED_NOREPLACE,
            -1,
            0,
        )
    };
    if mapped == libc::MAP_FAILED || mapped as u64 != tramp_addr {
        bail!(
            "mmap trampoline at {tramp_addr:#x} failed: {}",
            std::io::Error::last_os_error()
        );
    }

    // 7. Populate trampoline memory.
    unsafe {
        std::ptr::copy_nonoverlapping(
            RESTORER_BLOB.as_ptr(),
            tramp_addr as *mut u8,
            RESTORER_BLOB.len(),
        );
        if !unmaps.is_empty() {
            std::ptr::copy_nonoverlapping(
                unmaps.as_ptr(),
                (tramp_addr + unmaps_off) as *mut RestorerUnmap,
                unmaps.len(),
            );
        }
        if !vmas.is_empty() {
            std::ptr::copy_nonoverlapping(
                vmas.as_ptr(),
                (tramp_addr + vmas_off) as *mut RestorerVma,
                vmas.len(),
            );
        }
        if !snap.page_runs.is_empty() {
            std::ptr::copy_nonoverlapping(
                snap.page_runs.as_ptr(),
                (tramp_addr + page_runs_off) as *mut RestorerPageRun,
                snap.page_runs.len(),
            );
        }
        if !snap.xstate.is_empty() {
            std::ptr::copy_nonoverlapping(
                snap.xstate.as_ptr(),
                (tramp_addr + xstate_off) as *mut u8,
                snap.xstate.len(),
            );
        }
        if !close_fds.is_empty() {
            std::ptr::copy_nonoverlapping(
                close_fds.as_ptr(),
                (tramp_addr + close_fds_off) as *mut i32,
                close_fds.len(),
            );
        }

        let mut regs = snap.regs;
        if regs.fs_base == 0 && snap.parasite_output.fs_base != 0 {
            regs.fs_base = snap.parasite_output.fs_base;
        }

        let args = RestorerArgs {
            magic: RESTORER_MAGIC,
            pages_fd,
            unmap_count: unmaps.len() as u32,
            vma_count: vmas.len() as u32,
            page_run_count: snap.page_runs.len() as u32,
            unmaps_ptr: tramp_addr + unmaps_off,
            vmas_ptr: tramp_addr + vmas_off,
            page_runs_ptr: tramp_addr + page_runs_off,
            cur_vdso_addr,
            cur_vdso_len,
            saved_vdso_addr,
            cur_vvar_addr,
            cur_vvar_len,
            saved_vvar_addr,
            regs,
            sigmask: snap.sigmask,
            sigactions: snap.parasite_output.sigactions,
            altstack: snap.parasite_output.altstack,
            itimers: snap.parasite_output.itimers,
            xstate_ptr: if snap.xstate.is_empty() {
                0
            } else {
                tramp_addr + xstate_off
            },
            xstate_len: snap.xstate.len() as u32,
            close_fds_count: close_fds.len() as u32,
            close_fds_ptr: if close_fds.is_empty() {
                0
            } else {
                tramp_addr + close_fds_off
            },
            sigframe_scratch: tramp_addr + sigframe_off,
            worker_count: worker_count as u32,
            _mt_pad: 0,
            workers_ptr: if worker_count > 0 {
                tramp_addr + workers_off
            } else {
                0
            },
            barrier_ptr: if worker_count > 0 {
                tramp_addr + barrier_off
            } else {
                0
            },
        };

        if worker_count > 0 {
            for (i, w) in workers.iter().enumerate() {
                let (wx_off, wsf_off, wst_off) = worker_layouts[i];
                if !w.xstate.is_empty() {
                    std::ptr::copy_nonoverlapping(
                        w.xstate.as_ptr(),
                        (tramp_addr + wx_off) as *mut u8,
                        w.xstate.len(),
                    );
                }
                let fs_base = if w.fs_base != 0 {
                    w.fs_base
                } else {
                    w.regs.fs_base
                };
                let rt = RestorerThread {
                    regs: w.regs,
                    sigmask: w.sigmask,
                    fs_base,
                    gs_base: w.regs.gs_base,
                    xstate_ptr: if w.xstate.is_empty() {
                        0
                    } else {
                        tramp_addr + wx_off
                    },
                    xstate_len: w.xstate.len() as u32,
                    _pad: 0,
                    sigframe_scratch: tramp_addr + wsf_off,
                    worker_stack_top: (tramp_addr + wst_off + worker_stack_size) & !15u64,
                    clear_child_tid: w.clear_child_tid,
                };
                let dst = (tramp_addr + workers_off) as *mut RestorerThread;
                std::ptr::write(dst.add(i), rt);
            }
        }

        std::ptr::write((tramp_addr + args_off) as *mut RestorerArgs, args);

        // Unregister glibc rseq before unmapping old TLS inside RESTORER_BLOB.
        unregister_glibc_rseq();

        // 8. Switch stack to the private trampoline stack (SysV ABI: rsp % 16 == 8 on entry)
        //    and jump to RESTORER_BLOB(_start)!
        let new_rsp = ((tramp_addr + stack_bottom_off + stack_size) & !15u64) - 8;
        let args_ptr = tramp_addr + args_off;
        core::arch::asm!(
            "mov rsp, {rsp}",
            "mov rdi, {args}",
            "jmp {entry}",
            rsp = in(reg) new_rsp,
            args = in(reg) args_ptr,
            entry = in(reg) tramp_addr,
            options(noreturn)
        );
    }
}
