//! Host-side rootless process dumper (x86_64 Linux, zero CRIU).

use crate::PARASITE_BLOB;
use crate::abi::{
    PARASITE_MAGIC, RestorerPageRun, RestorerVma, VMA_FLAG_ANON, VMA_FLAG_FILE, VMA_FLAG_HAS_PAGES,
    VMA_FLAG_SHARED, VMA_FLAG_VDSO, VMA_FLAG_VVAR,
};
use crate::bundle::{
    CheckpointManifest, ProcessSnapshot, SavedFdPayload, ThreadSnapshot, current_kernel_release,
    load_bundle_resolved, save_bundle_with_fd_blobs,
};
use crate::fd_steal::PidFd;
use crate::procfs::{
    FdInfo, VmaKind, inspect_fds, list_threads, parse_epoll_fdinfo, parse_eventfd_fdinfo,
    parse_maps, parse_status_sigblk, parse_timerfd_fdinfo, read_resident_pages,
};
use crate::ptrace::SeizedProcess;
use anyhow::{Context, Result, bail};
use nix::sys::signal::{Signal, kill};
use nix::sys::stat::fstat;
use nix::sys::uio::pread;
use nix::unistd::{Pid, read, write};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileExt;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

const PAGE_SIZE: usize = 4096;

/// Captures special file descriptors (`memfd`, unlinked `(deleted)` files, and
/// self-paired pipes) using `pidfd_open` + `pidfd_getfd` without touching the
/// tracee's seek offsets or dropping buffered pipe bytes on `--leave-running`.
fn capture_special_fds(
    pid: i32,
    fds: &[FdInfo],
    leave_running: bool,
) -> (BTreeMap<i32, SavedFdPayload>, BTreeMap<String, Vec<u8>>) {
    let mut special_fds = BTreeMap::new();
    let mut fd_blobs = BTreeMap::new();

    let Ok(pidfd) = PidFd::open(pid, 0) else {
        return (special_fds, fd_blobs);
    };

    // Group pipe FDs by inode so we can detect self-paired pipes (both ends in this process).
    let mut pipe_inodes: BTreeMap<u64, Vec<&FdInfo>> = BTreeMap::new();
    for info in fds {
        if info.fd <= 2 {
            if let Ok(stolen) = pidfd.getfd(info.fd, 0)
                && let Some(tty) = crate::net::capture_tty_state(stolen.as_raw_fd())
            {
                special_fds.insert(info.fd, SavedFdPayload::Tty(tty));
            }
            continue;
        }
        if let Some(rest) = info.target.strip_prefix("pipe:[")
            && let Some(inode_str) = rest.strip_suffix(']')
            && let Ok(inode) = inode_str.parse::<u64>()
        {
            pipe_inodes.entry(inode).or_default().push(info);
            continue;
        }

        // Capture memfd descriptors (`/memfd:<name>` or `/memfd:<name> (deleted)`).
        if let Some(rest) = info.target.strip_prefix("/memfd:") {
            let name = rest.strip_suffix(" (deleted)").unwrap_or(rest).to_string();
            if let Ok(stolen) = pidfd.getfd(info.fd, 0)
                && let Ok(bytes) = pread_all_fd(&stolen)
            {
                let filename = format!("memfd_{}.bin", info.fd);
                fd_blobs.insert(filename.clone(), bytes);
                special_fds.insert(info.fd, SavedFdPayload::Memfd { name, filename });
            }
            continue;
        }

        // Capture unlinked regular files (`/... (deleted)`).
        if info.target.starts_with('/')
            && info.target.ends_with(" (deleted)")
            && let Ok(stolen) = pidfd.getfd(info.fd, 0)
            && let Ok(bytes) = pread_all_fd(&stolen)
        {
            let filename = format!("deleted_{}.bin", info.fd);
            fd_blobs.insert(filename.clone(), bytes);
            special_fds.insert(info.fd, SavedFdPayload::DeletedFile { filename });
            continue;
        }

        // Capture eventfd, timerfd, and epoll descriptors from /proc/<pid>/fdinfo/<fd>.
        if info.target.contains("anon_inode:[eventfd]") {
            if let Ok(text) = fs::read_to_string(format!("/proc/{pid}/fdinfo/{}", info.fd))
                && let Some(counter) = parse_eventfd_fdinfo(&text)
            {
                let create_flags =
                    (info.flags as u32) & (libc::O_NONBLOCK | libc::O_CLOEXEC) as u32;
                special_fds.insert(
                    info.fd,
                    SavedFdPayload::EventFd {
                        counter,
                        flags: create_flags,
                    },
                );
            }
            continue;
        }
        if info.target.contains("anon_inode:[timerfd]") {
            if let Ok(text) = fs::read_to_string(format!("/proc/{pid}/fdinfo/{}", info.fd))
                && let Some(tfd) = parse_timerfd_fdinfo(&text)
            {
                let create_flags =
                    (info.flags as u32) & (libc::O_NONBLOCK | libc::O_CLOEXEC) as u32;
                special_fds.insert(
                    info.fd,
                    SavedFdPayload::TimerFd {
                        clock_id: tfd.clock_id,
                        flags: create_flags,
                        interval_sec: tfd.interval_sec,
                        interval_nsec: tfd.interval_nsec,
                        value_sec: tfd.value_sec,
                        value_nsec: tfd.value_nsec,
                    },
                );
            }
            continue;
        }
        if info.target.contains("anon_inode:[eventpoll]")
            && let Ok(text) = fs::read_to_string(format!("/proc/{pid}/fdinfo/{}", info.fd))
        {
            let entries = parse_epoll_fdinfo(&text);
            special_fds.insert(info.fd, SavedFdPayload::Epoll { entries });
        }
    }

    // Handle self-paired pipes: drain buffered bytes via FIONREAD + non-blocking read.
    for (inode, ends) in pipe_inodes {
        let mut read_end: Option<&FdInfo> = None;
        let mut write_end: Option<&FdInfo> = None;
        for e in &ends {
            let acc = (e.flags as i32) & libc::O_ACCMODE;
            if acc == libc::O_RDONLY {
                read_end = Some(*e);
            } else if acc == libc::O_WRONLY || acc == libc::O_RDWR {
                write_end = Some(*e);
            }
        }
        if let (Some(r_info), Some(w_info)) = (read_end, write_end) {
            let mut blob_name: Option<String> = None;
            if let Ok(stolen_r) = pidfd.getfd(r_info.fd, 0) {
                let mut avail: libc::c_int = 0;
                let rc = unsafe { libc::ioctl(stolen_r.as_raw_fd(), libc::FIONREAD, &mut avail) };
                if rc == 0 && avail > 0 {
                    let mut buf = vec![0u8; avail as usize];
                    let mut got = 0usize;
                    while got < buf.len() {
                        match read(&stolen_r, &mut buf[got..]) {
                            Ok(0) | Err(_) => break,
                            Ok(n) => got += n,
                        }
                    }
                    buf.truncate(got);

                    // If we are leaving the target alive, push the drained bytes back into the pipe.
                    if leave_running
                        && !buf.is_empty()
                        && let Ok(stolen_w) = pidfd.getfd(w_info.fd, 0)
                    {
                        let mut written = 0usize;
                        while written < buf.len() {
                            match write(&stolen_w, &buf[written..]) {
                                Ok(0) | Err(_) => break,
                                Ok(n) => written += n,
                            }
                        }
                    }

                    if !buf.is_empty() {
                        let fname = format!("pipe_{inode}.bin");
                        fd_blobs.insert(fname.clone(), buf);
                        blob_name = Some(fname);
                    }
                }
            }

            special_fds.insert(
                r_info.fd,
                SavedFdPayload::Pipe {
                    inode,
                    is_write_end: false,
                    filename: blob_name.clone(),
                },
            );
            special_fds.insert(
                w_info.fd,
                SavedFdPayload::Pipe {
                    inode,
                    is_write_end: true,
                    filename: None,
                },
            );
        }
    }

    crate::net::capture_socket_fds(
        pid,
        &pidfd,
        fds,
        leave_running,
        &mut special_fds,
        &mut fd_blobs,
    );

    (special_fds, fd_blobs)
}

/// Reads the entire contents of a seekable FD using `pread(2)` so the underlying
/// open file description's seek offset is never mutated.
fn pread_all_fd(fd: &std::os::fd::OwnedFd) -> Result<Vec<u8>> {
    let st = fstat(fd).context("fstat failed")?;
    let size = st.st_size.max(0) as usize;
    let mut out = vec![0u8; size];
    let mut off = 0usize;
    while off < size {
        match pread(fd, &mut out[off..], off as i64) {
            Ok(0) => {
                out.truncate(off);
                break;
            }
            Ok(n) => off += n,
            Err(nix::errno::Errno::EINTR) => continue,
            Err(err) => bail!("pread failed: {err}"),
        }
    }
    Ok(out)
}

/// Checkpoints a single-threaded process `pid` into `bundle_dir`.
///
/// If `leave_running` is false, the original process is killed (`SIGKILL`) after
/// the bundle is durably written to disk. If true, original registers are restored
/// and the process is detached so it resumes running.
pub fn checkpoint_pid(
    pid: i32,
    bundle_dir: &Path,
    leave_running: bool,
) -> Result<CheckpointManifest> {
    checkpoint_pid_incremental(pid, bundle_dir, None, leave_running)
}

/// Checkpoints a (single- or multi-threaded) process `pid` into `bundle_dir`.
///
/// When `parent_bundle_dir` is `Some`, performs an incremental delta checkpoint:
/// only 4 KiB pages that differ from the resolved parent bundle at the same
/// virtual address are written to `pages.img`, and `manifest.parent_bundle` links
/// back to the parent.
pub fn checkpoint_pid_incremental(
    pid: i32,
    bundle_dir: &Path,
    parent_bundle_dir: Option<&Path>,
    leave_running: bool,
) -> Result<CheckpointManifest> {
    // Load resolved parent pages upfront (before seizing) so freeze time stays minimal.
    let parent_loaded = match parent_bundle_dir {
        Some(pdir) => Some((
            fs::canonicalize(pdir)
                .unwrap_or_else(|_| pdir.to_path_buf())
                .to_string_lossy()
                .into_owned(),
            load_bundle_resolved(pdir)
                .with_context(|| format!("load parent bundle {}", pdir.display()))?,
        )),
        None => None,
    };
    let mut parent_pages: BTreeMap<u64, &[u8]> = BTreeMap::new();
    if let Some((_, ref loaded)) = parent_loaded {
        for run in &loaded.snapshot.page_runs {
            let mut off = 0usize;
            while (off as u64) < run.len {
                let start = run.img_offset as usize + off;
                if start + PAGE_SIZE <= loaded.pages.len() {
                    parent_pages.insert(
                        run.dest_addr + off as u64,
                        &loaded.pages[start..start + PAGE_SIZE],
                    );
                }
                off += PAGE_SIZE;
            }
        }
    }

    let mut seized =
        SeizedProcess::seize(pid).with_context(|| format!("seize target pid {pid}"))?;

    // Simultaneously seize all worker threads so memory cannot mutate mid-dump.
    let mut worker_guards: Vec<(i32, SeizedProcess)> = Vec::new();
    let mut seized_tids = std::collections::BTreeSet::new();
    seized_tids.insert(pid);
    loop {
        let mut added = false;
        if let Ok(tids) = list_threads(pid) {
            for tid in tids {
                if seized_tids.insert(tid)
                    && let Ok(t_seized) = SeizedProcess::seize(tid)
                {
                    worker_guards.push((tid, t_seized));
                    added = true;
                }
            }
        }
        if !added {
            break;
        }
    }

    // 1. Capture registers, xstate, signal mask, FDs, CWD, and VMA map.
    let regs = seized.get_regs().context("get_regs")?;
    let xstate = seized.get_xstate().context("get_xstate")?;
    let sigmask = parse_status_sigblk(pid).context("parse_status_sigblk")?;
    let maps = parse_maps(pid).context("parse_maps")?;
    let fds = inspect_fds(pid).context("inspect_fds")?;
    let cwd = fs::read_link(format!("/proc/{pid}/cwd"))
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|_| "/".to_string());

    // 2. Capture special FDs (memfd, unlinked regular files, self-paired pipes) via pidfd_getfd.
    let (special_fds, fd_blobs) = capture_special_fds(pid, &fds, leave_running);

    // 3. Inject and run the freestanding Zig PIC parasite (seccomp-safe read-only syscalls).
    let parasite_output = seized
        .run_parasite(PARASITE_BLOB)
        .context("run Zig parasite")?;
    if parasite_output.magic != PARASITE_MAGIC {
        bail!(
            "parasite output magic mismatch: got {:#x}, expected {:#x}",
            parasite_output.magic,
            PARASITE_MAGIC
        );
    }
    if parasite_output.status != 0 {
        bail!(
            "parasite exited with error status {}",
            parasite_output.status
        );
    }

    // 4. Build VMA table and stream resident dirty/non-zero pages into `pages`.
    let mut vmas = Vec::new();
    let mut vma_paths = Vec::new();
    let mut page_runs = Vec::new();
    let mut pages = Vec::<u8>::new();

    for m in &maps {
        if m.kind == VmaKind::Vsyscall {
            continue;
        }
        let len = m.end.saturating_sub(m.start);
        if len == 0 {
            continue;
        }

        let mut flags = 0u32;
        if m.shared {
            flags |= VMA_FLAG_SHARED;
        }

        let (vma_path, dump_pages, diff_against_file) = match m.kind {
            VmaKind::Vdso => {
                flags |= VMA_FLAG_VDSO;
                (None, false, false)
            }
            VmaKind::Vvar => {
                flags |= VMA_FLAG_VVAR;
                (None, false, false)
            }
            VmaKind::Anon | VmaKind::Heap | VmaKind::Stack => {
                flags |= VMA_FLAG_ANON;
                (None, m.read, false)
            }
            VmaKind::File => {
                let path = m.pathname.clone();
                let is_usable_file = path
                    .as_deref()
                    .is_some_and(|p| p.starts_with('/') && !p.ends_with(" (deleted)"));
                if is_usable_file {
                    flags |= VMA_FLAG_FILE;
                    // Dump non-exec private file mappings (both rw-p .data/.got and r--p GNU_RELRO .got,
                    // which ld.so modifies before mprotecting read-only). For r--p mappings, diff against
                    // the backing file so clean .rodata pages are not duplicated in pages.img.
                    let should_dump = m.read && !m.exec && !m.shared;
                    let diff_file = should_dump && !m.write;
                    (path, should_dump, diff_file)
                } else {
                    flags |= VMA_FLAG_ANON;
                    (None, m.read, false)
                }
            }
            VmaKind::Vsyscall => unreachable!(),
        };

        let backing_file = if diff_against_file {
            vma_path.as_deref().and_then(|p| File::open(p).ok())
        } else {
            None
        };

        let mut first_img_offset = u64::MAX;
        if dump_pages {
            let runs = read_resident_pages(pid, m.start, m.end)?;
            for (run_start, run_len) in runs {
                let mut offset = 0u64;
                let mut cur_run_start: Option<u64> = None;
                let mut cur_run_img_off: u64 = 0;
                let mut cur_run_len: u64 = 0;
                let mut page_buf = [0u8; PAGE_SIZE];
                let mut file_buf = [0u8; PAGE_SIZE];

                while offset < run_len {
                    let addr = run_start + offset;
                    offset += PAGE_SIZE as u64;

                    let skip = if seized.read_mem(addr, &mut page_buf).is_err()
                        || ((flags & VMA_FLAG_ANON) != 0 && page_buf.iter().all(|&b| b == 0))
                        || parent_pages
                            .get(&addr)
                            .is_some_and(|prev| *prev == page_buf.as_slice())
                    {
                        true
                    } else if let Some(ref bf) = backing_file {
                        file_buf.fill(0);
                        let file_off = m.offset + (addr - m.start);
                        match bf.read_at(&mut file_buf, file_off) {
                            Ok(_) => page_buf == file_buf,
                            Err(_) => false,
                        }
                    } else {
                        false
                    };

                    if skip {
                        if let Some(s) = cur_run_start.take() {
                            page_runs.push(RestorerPageRun {
                                dest_addr: s,
                                len: cur_run_len,
                                img_offset: cur_run_img_off,
                            });
                            cur_run_len = 0;
                        }
                        continue;
                    }

                    let img_off = pages.len() as u64;
                    if first_img_offset == u64::MAX {
                        first_img_offset = img_off;
                    }
                    pages.extend_from_slice(&page_buf);

                    if cur_run_start.is_some() {
                        cur_run_len += PAGE_SIZE as u64;
                    } else {
                        cur_run_start = Some(addr);
                        cur_run_img_off = img_off;
                        cur_run_len = PAGE_SIZE as u64;
                    }
                }

                if let Some(s) = cur_run_start {
                    page_runs.push(RestorerPageRun {
                        dest_addr: s,
                        len: cur_run_len,
                        img_offset: cur_run_img_off,
                    });
                }
            }

            let parent_has_vma_pages =
                !parent_pages.is_empty() && parent_pages.range(m.start..m.end).next().is_some();
            if first_img_offset != u64::MAX || parent_has_vma_pages {
                flags |= VMA_FLAG_HAS_PAGES;
            }
        }

        vmas.push(RestorerVma {
            start: m.start,
            len,
            prot: m.prot(),
            flags,
            file_fd: -1,
            _pad: 0,
            file_offset: m.offset,
            pages_img_offset: first_img_offset,
        });
        vma_paths.push(vma_path);
    }

    let created_unix_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let mut threads = vec![ThreadSnapshot {
        tid: pid,
        regs: regs.into(),
        xstate: xstate.clone(),
        sigmask,
        fs_base: parasite_output.fs_base,
        clear_child_tid: 0,
    }];
    // Map a temporary RW scratch page (after VMA dumping so it never enters the
    // snapshot) to query each worker's exact kernel `clear_child_tid` pointer
    // via `prctl(PR_GET_TID_ADDRESS)`. This handles both older glibc (`pd->tid`
    // at fs+0x2d0) and glibc 2.41+ (`pd->joinstate`).
    let ctid_scratch = if !worker_guards.is_empty() {
        seized
            .remote_mmap(PAGE_SIZE, (libc::PROT_READ | libc::PROT_WRITE) as u32)
            .ok()
    } else {
        None
    };
    for (tid, t_seized) in &mut worker_guards {
        if let (Ok(t_regs), Ok(t_xstate)) = (t_seized.get_regs(), t_seized.get_xstate()) {
            let t_sigmask = parse_status_sigblk(*tid)
                .with_context(|| format!("read sigblk mask for worker tid {tid}"))?;
            let mut clear_child_tid = ctid_scratch
                .and_then(|scratch| t_seized.get_clear_child_tid(scratch).ok())
                .unwrap_or(0);
            if clear_child_tid == 0 && t_regs.fs_base != 0 {
                // Fallback when CONFIG_CHECKPOINT_RESTORE / PR_GET_TID_ADDRESS is unavailable.
                let needle = tid.to_le_bytes();
                let mut canonical_word = [0u8; 4];
                if seized
                    .read_mem(t_regs.fs_base.saturating_add(0x2d0), &mut canonical_word)
                    .is_ok()
                    && canonical_word == needle
                {
                    clear_child_tid = t_regs.fs_base.saturating_add(0x2d0);
                } else {
                    // Clamp fallback scan to the end of the VMA containing fs_base + 0x200
                    // so an adjacent unmapped guard page does not abort the entire read.
                    let scan_start = t_regs.fs_base.saturating_add(0x200);
                    let vma_end = vmas
                        .iter()
                        .find(|v| {
                            scan_start >= v.start && scan_start < v.start.saturating_add(v.len)
                        })
                        .map(|v| v.start.saturating_add(v.len))
                        .unwrap_or(scan_start.saturating_add(0x400));
                    let scan_len = (vma_end.saturating_sub(scan_start)).min(0x400) as usize & !3;
                    if scan_len >= 4 {
                        let mut tls_win = vec![0u8; scan_len];
                        if seized.read_mem(scan_start, &mut tls_win).is_ok() {
                            for off in (0..tls_win.len()).step_by(4) {
                                if tls_win[off..off + 4] == needle {
                                    clear_child_tid = scan_start + off as u64;
                                    break;
                                }
                            }
                        }
                    }
                }
            }
            threads.push(ThreadSnapshot {
                tid: *tid,
                regs: t_regs.into(),
                xstate: t_xstate,
                sigmask: t_sigmask,
                fs_base: t_regs.fs_base,
                clear_child_tid,
            });
        }
    }
    if let Some(scratch) = ctid_scratch {
        let _ = seized.remote_munmap(scratch, PAGE_SIZE);
    }

    let snapshot = ProcessSnapshot {
        regs: regs.into(),
        xstate,
        sigmask,
        parasite_output,
        vmas,
        vma_paths,
        page_runs,
        fds,
        special_fds,
        cwd,
        threads,
        namespace: None,
        vdso_symbols: match crate::vdso::inspect_host_vdso() {
            Ok((_, _, syms)) => Some(syms),
            Err(err) => {
                eprintln!("checkpoint-rs: warning: failed to inspect host [vdso]: {err:#}");
                None
            }
        },
    };

    let manifest = CheckpointManifest {
        version: 1,
        pid,
        arch: std::env::consts::ARCH.to_string(),
        kernel_release: current_kernel_release(),
        created_unix_secs,
        pages_len: pages.len() as u64,
        vma_count: snapshot.vmas.len(),
        page_run_count: snapshot.page_runs.len(),
        fd_count: snapshot.fds.len(),
        parent_bundle: parent_loaded.as_ref().map(|(p, _)| p.clone()),
    };

    save_bundle_with_fd_blobs(bundle_dir, &manifest, &snapshot, &pages, &fd_blobs)
        .context("save checkpoint bundle")?;

    if leave_running {
        for (_, w) in worker_guards {
            let _ = w.detach();
        }
        seized.detach().context("detach tracee")?;
    } else {
        // Send process-wide SIGKILL while all threads are ptrace-stopped so zero
        // user-space instructions execute after snapshot, then detach/reap worker
        // TIDs so the thread-group leader can be reaped by its parent immediately.
        let _ = kill(Pid::from_raw(pid), Signal::SIGKILL);
        for (tid, mut w) in worker_guards {
            w.mark_dead();
            unsafe {
                let _ = libc::ptrace(libc::PTRACE_DETACH, tid, 0usize, libc::SIGKILL);
                let mut st = 0i32;
                let _ = libc::waitpid(tid, &mut st, libc::__WALL);
            }
        }
        seized.mark_dead();
        unsafe {
            let _ = libc::ptrace(libc::PTRACE_DETACH, pid, 0usize, libc::SIGKILL);
        }
    }

    Ok(manifest)
}
