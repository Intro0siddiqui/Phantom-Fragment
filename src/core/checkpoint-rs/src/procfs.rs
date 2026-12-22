//! `/proc/<pid>` inspection helpers for maps, pagemap, signal mask, and open FDs.

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::os::unix::fs::FileExt;
use std::path::Path;

pub const PAGE_SIZE: u64 = 4096;
const PAGEMAP_PRESENT_BIT: u64 = 1 << 63;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum VmaKind {
    Anon,
    File,
    Heap,
    Stack,
    Vdso,
    Vvar,
    Vsyscall,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MapEntry {
    pub start: u64,
    pub end: u64,
    pub read: bool,
    pub write: bool,
    pub exec: bool,
    pub shared: bool,
    pub offset: u64,
    pub dev: String,
    pub inode: u64,
    pub pathname: Option<String>,
    pub kind: VmaKind,
}

impl MapEntry {
    pub fn len(&self) -> u64 {
        self.end.saturating_sub(self.start)
    }

    pub fn is_empty(&self) -> bool {
        self.start >= self.end
    }

    /// Returns Linux `PROT_*` bitmask matching `r`/`w`/`x`.
    pub fn prot(&self) -> u32 {
        let mut prot = 0u32;
        if self.read {
            prot |= libc::PROT_READ as u32;
        }
        if self.write {
            prot |= libc::PROT_WRITE as u32;
        }
        if self.exec {
            prot |= libc::PROT_EXEC as u32;
        }
        prot
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FdInfo {
    pub fd: i32,
    pub target: String,
    pub pos: u64,
    pub flags: u64,
}

fn classify_vma(pathname: Option<&str>) -> VmaKind {
    match pathname {
        None => VmaKind::Anon,
        Some("[heap]") => VmaKind::Heap,
        Some("[stack]") => VmaKind::Stack,
        Some(p) if p.starts_with("[stack:") => VmaKind::Stack,
        Some("[vdso]") => VmaKind::Vdso,
        Some("[vvar]") => VmaKind::Vvar,
        Some("[vvar_vclock]") => VmaKind::Vvar,
        Some("[vsyscall]") => VmaKind::Vsyscall,
        Some(p) if p.starts_with('/') => VmaKind::File,
        Some(_) => VmaKind::Anon,
    }
}

/// Parses `/proc/<pid>/maps` text into structured `MapEntry` records.
pub fn parse_maps_str(content: &str) -> Result<Vec<MapEntry>> {
    let mut entries = Vec::new();
    for (lineno, line) in content.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.splitn(6, ' ');
        let range = parts
            .next()
            .with_context(|| format!("maps line {}: missing range", lineno + 1))?;
        let perms = parts
            .next()
            .with_context(|| format!("maps line {}: missing perms", lineno + 1))?;
        let offset_str = parts
            .next()
            .with_context(|| format!("maps line {}: missing offset", lineno + 1))?;
        let dev = parts
            .next()
            .with_context(|| format!("maps line {}: missing dev", lineno + 1))?
            .to_string();
        let inode_str = parts
            .next()
            .with_context(|| format!("maps line {}: missing inode", lineno + 1))?;
        let pathname = parts
            .next()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);

        let (start_s, end_s) = range
            .split_once('-')
            .with_context(|| format!("maps line {}: malformed range '{range}'", lineno + 1))?;
        let start = u64::from_str_radix(start_s, 16)
            .with_context(|| format!("maps line {}: bad start '{start_s}'", lineno + 1))?;
        let end = u64::from_str_radix(end_s, 16)
            .with_context(|| format!("maps line {}: bad end '{end_s}'", lineno + 1))?;

        let perm_bytes = perms.as_bytes();
        if perm_bytes.len() < 4 {
            bail!("maps line {}: malformed perms '{perms}'", lineno + 1);
        }
        let read = perm_bytes[0] == b'r';
        let write = perm_bytes[1] == b'w';
        let exec = perm_bytes[2] == b'x';
        let shared = perm_bytes[3] == b's';

        let offset = u64::from_str_radix(offset_str, 16)
            .with_context(|| format!("maps line {}: bad offset '{offset_str}'", lineno + 1))?;
        let inode = inode_str
            .parse::<u64>()
            .with_context(|| format!("maps line {}: bad inode '{inode_str}'", lineno + 1))?;

        let kind = classify_vma(pathname.as_deref());
        entries.push(MapEntry {
            start,
            end,
            read,
            write,
            exec,
            shared,
            offset,
            dev,
            inode,
            pathname,
            kind,
        });
    }
    Ok(entries)
}

/// Reads and parses `/proc/<pid>/maps`.
pub fn parse_maps(pid: i32) -> Result<Vec<MapEntry>> {
    let path = format!("/proc/{pid}/maps");
    let content = fs::read_to_string(&path).with_context(|| format!("read {path}"))?;
    parse_maps_str(&content)
}

/// Reads and parses `/proc/self/maps` (works even inside a fresh PID namespace
/// where `/proc` is still mounted from the parent PID namespace).
pub fn parse_maps_self() -> Result<Vec<MapEntry>> {
    let content = fs::read_to_string("/proc/self/maps").context("read /proc/self/maps")?;
    parse_maps_str(&content)
}

/// Reads `/proc/<pid>/pagemap` for `[start, end)` and coalesces contiguous
/// resident (present bit 63 set) pages into `(addr, len)` runs.
pub fn read_resident_pages(pid: i32, start: u64, end: u64) -> Result<Vec<(u64, u64)>> {
    if start >= end {
        return Ok(Vec::new());
    }
    if !start.is_multiple_of(PAGE_SIZE) || !end.is_multiple_of(PAGE_SIZE) {
        bail!("read_resident_pages requires page-aligned range: [{start:#x}, {end:#x})");
    }

    let path = format!("/proc/{pid}/pagemap");
    let file = match File::open(&path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            // Hardened kernels/containers may deny /proc/<pid>/pagemap to unprivileged users.
            // Fall back to treating the range as potentially resident; dump.rs strips zero pages.
            return Ok(vec![(start, end - start)]);
        }
        Err(e) => return Err(e).with_context(|| format!("open {path}")),
    };

    let num_pages = ((end - start) / PAGE_SIZE) as usize;
    let first_vpn = start / PAGE_SIZE;
    let mut raw = vec![0u8; num_pages * 8];
    file.read_exact_at(&mut raw, first_vpn * 8)
        .with_context(|| format!("read {path} for [{start:#x}, {end:#x})"))?;

    let mut runs: Vec<(u64, u64)> = Vec::new();
    let mut run_start: Option<u64> = None;
    let mut run_len: u64 = 0;

    for (i, chunk) in raw.as_chunks::<8>().0.iter().enumerate() {
        let entry = u64::from_ne_bytes(*chunk);
        let present = (entry & PAGEMAP_PRESENT_BIT) != 0;
        let addr = start + (i as u64) * PAGE_SIZE;

        if present {
            if run_start.is_some() {
                run_len += PAGE_SIZE;
            } else {
                run_start = Some(addr);
                run_len = PAGE_SIZE;
            }
        } else if let Some(s) = run_start.take() {
            runs.push((s, run_len));
            run_len = 0;
        }
    }

    if let Some(s) = run_start {
        runs.push((s, run_len));
    }

    Ok(runs)
}

/// Parses the `SigBlk:` hex bitmask from `/proc/<pid>/status` content.
pub fn parse_status_sigblk_str(content: &str) -> Result<u64> {
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("SigBlk:") {
            let hex = rest.trim();
            return u64::from_str_radix(hex, 16)
                .with_context(|| format!("invalid SigBlk hex '{hex}'"));
        }
    }
    bail!("SigBlk field not found in status output");
}

/// Reads `SigBlk:` hex mask from `/proc/<pid>/status`.
pub fn parse_status_sigblk(pid: i32) -> Result<u64> {
    let path = format!("/proc/{pid}/status");
    let content = fs::read_to_string(&path).with_context(|| format!("read {path}"))?;
    parse_status_sigblk_str(&content)
}

fn parse_fdinfo_str(content: &str) -> (u64, u64) {
    let mut pos = 0u64;
    let mut flags = 0u64;
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("pos:") {
            if let Ok(v) = rest.trim().parse::<u64>() {
                pos = v;
            }
        } else if let Some(rest) = line.strip_prefix("flags:")
            && let Ok(v) = u64::from_str_radix(rest.trim(), 8)
        {
            flags = v;
        }
    }
    (pos, flags)
}

/// Inspects open file descriptors via `/proc/<pid>/fd/*` and `/proc/<pid>/fdinfo/*`.
pub fn inspect_fds(pid: i32) -> Result<Vec<FdInfo>> {
    let fd_dir = format!("/proc/{pid}/fd");
    let mut fds = Vec::new();

    for entry in fs::read_dir(&fd_dir).with_context(|| format!("read_dir {fd_dir}"))? {
        let entry = match entry {
            Ok(e) => e,
            Err(_) => continue,
        };
        let name = entry.file_name();
        let Some(fd_str) = name.to_str() else {
            continue;
        };
        let Ok(fd) = fd_str.parse::<i32>() else {
            continue;
        };

        let link_path = Path::new(&fd_dir).join(fd_str);
        let Ok(target_path) = fs::read_link(&link_path) else {
            // FD may have been closed between read_dir and read_link (e.g., the dir fd itself).
            continue;
        };
        let target = target_path.to_string_lossy().into_owned();

        let fdinfo_path = format!("/proc/{pid}/fdinfo/{fd}");
        let (pos, flags) = match fs::read_to_string(&fdinfo_path) {
            Ok(text) => parse_fdinfo_str(&text),
            Err(_) => (0, 0),
        };

        fds.push(FdInfo {
            fd,
            target,
            pos,
            flags,
        });
    }

    fds.sort_by_key(|info| info.fd);
    Ok(fds)
}

/// Lists thread IDs (TIDs) for a process from `/proc/<pid>/task/`.
pub fn list_threads(pid: i32) -> Result<Vec<i32>> {
    let task_dir = format!("/proc/{pid}/task");
    let mut tids = Vec::new();
    for entry in fs::read_dir(&task_dir).with_context(|| format!("read_dir {task_dir}"))? {
        let Ok(entry) = entry else { continue };
        if let Some(s) = entry.file_name().to_str()
            && let Ok(tid) = s.parse::<i32>()
        {
            tids.push(tid);
        }
    }
    tids.sort_unstable();
    Ok(tids)
}

/// Parses `eventfd-count:` (hex) from `/proc/<pid>/fdinfo/<fd>`.
pub fn parse_eventfd_fdinfo(content: &str) -> Option<u64> {
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("eventfd-count:") {
            return u64::from_str_radix(rest.trim(), 16).ok();
        }
    }
    None
}

/// Parsed `timerfd` state from `/proc/<pid>/fdinfo/<fd>`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedTimerFd {
    pub clock_id: i32,
    pub interval_sec: i64,
    pub interval_nsec: i64,
    pub value_sec: i64,
    pub value_nsec: i64,
}

fn parse_sec_nsec_pair(s: &str) -> Option<(i64, i64)> {
    let inner = s.trim().strip_prefix('(')?.strip_suffix(')')?;
    let (sec_s, nsec_s) = inner.split_once(',')?;
    let sec = sec_s.trim().parse::<i64>().ok()?;
    let nsec = nsec_s.trim().parse::<i64>().ok()?;
    Some((sec, nsec))
}

/// Parses `clockid:`, `it_interval:`, and `it_value:` from `/proc/<pid>/fdinfo/<fd>`.
pub fn parse_timerfd_fdinfo(content: &str) -> Option<ParsedTimerFd> {
    let mut clock_id = None;
    let mut interval = (0i64, 0i64);
    let mut value = (0i64, 0i64);
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("clockid:") {
            clock_id = rest.trim().parse::<i32>().ok();
        } else if let Some(rest) = line.strip_prefix("it_interval:") {
            if let Some(p) = parse_sec_nsec_pair(rest) {
                interval = p;
            }
        } else if let Some(rest) = line.strip_prefix("it_value:")
            && let Some(p) = parse_sec_nsec_pair(rest)
        {
            value = p;
        }
    }
    Some(ParsedTimerFd {
        clock_id: clock_id?,
        interval_sec: interval.0,
        interval_nsec: interval.1,
        value_sec: value.0,
        value_nsec: value.1,
    })
}

/// Parses `tfd:` entries from an `epoll` `/proc/<pid>/fdinfo/<fd>`.
pub fn parse_epoll_fdinfo(content: &str) -> Vec<crate::bundle::EpollEntry> {
    let mut out = Vec::new();
    for line in content.lines() {
        let Some(rest) = line.strip_prefix("tfd:") else {
            continue;
        };
        let mut target_fd: Option<i32> = None;
        let mut events: u32 = 0;
        let mut data: u64 = 0;
        let mut iter = rest.split_whitespace();
        if let Some(t) = iter.next() {
            target_fd = t.parse::<i32>().ok();
        }
        while let Some(tok) = iter.next() {
            match tok {
                "events:" => {
                    if let Some(v) = iter.next() {
                        events = u32::from_str_radix(v.trim(), 16).unwrap_or(0);
                    }
                }
                "data:" => {
                    if let Some(v) = iter.next() {
                        data = u64::from_str_radix(v.trim(), 16).unwrap_or(0);
                    }
                }
                _ => {}
            }
        }
        if let Some(fd) = target_fd {
            out.push(crate::bundle::EpollEntry {
                target_fd: fd,
                events,
                data,
            });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_maps_sample_classification() {
        let sample = "\
55a100000000-55a100001000 r-xp 00000000 08:01 12345 /usr/bin/app
55a100002000-55a100003000 rw-p 00000000 00:00 0
55a100010000-55a100031000 rw-p 00000000 00:00 0 [heap]
7fff10000000-7fff10021000 rw-p 00000000 00:00 0 [stack]
7fff10100000-7fff10104000 r--p 00000000 00:00 0 [vvar]
7fff10104000-7fff10106000 r-xp 00000000 00:00 0 [vdso]
ffffffffff600000-ffffffffff601000 --xp 00000000 00:00 0 [vsyscall]
7f0000000000-7f0000001000 rw-s 00001000 00:05 99 /dev/shm/test
";
        let maps = parse_maps_str(sample).unwrap();
        assert_eq!(maps.len(), 8);
        assert_eq!(maps[0].kind, VmaKind::File);
        assert_eq!(maps[0].prot(), (libc::PROT_READ | libc::PROT_EXEC) as u32);
        assert!(!maps[0].shared);
        assert_eq!(maps[1].kind, VmaKind::Anon);
        assert_eq!(maps[2].kind, VmaKind::Heap);
        assert_eq!(maps[3].kind, VmaKind::Stack);
        assert_eq!(maps[4].kind, VmaKind::Vvar);
        assert_eq!(maps[5].kind, VmaKind::Vdso);
        assert_eq!(maps[6].kind, VmaKind::Vsyscall);
        assert_eq!(maps[7].kind, VmaKind::File);
        assert!(maps[7].shared);
        assert_eq!(maps[7].offset, 0x1000);
    }

    #[test]
    fn parse_status_sigblk_sample() {
        let sample = "Name:\ttest\nSigBlk:\t0000000000004002\nSigIgn:\t0000000000000000\n";
        assert_eq!(parse_status_sigblk_str(sample).unwrap(), 0x4002);
    }

    #[test]
    fn live_procfs_self_checks() {
        let pid = std::process::id() as i32;
        let maps = parse_maps(pid).unwrap();
        assert!(!maps.is_empty());
        assert!(maps.iter().any(|m| m.kind == VmaKind::Stack));

        // Verify pagemap coalescing on a freshly allocated resident buffer.
        let mut buf = vec![0xA5u8; (PAGE_SIZE * 4) as usize];
        // Touch every page so they are guaranteed resident.
        for i in 0..4 {
            buf[i * PAGE_SIZE as usize] = 0x5A;
        }
        let raw_ptr = buf.as_ptr() as u64;
        let start = (raw_ptr + PAGE_SIZE - 1) & !(PAGE_SIZE - 1);
        let end = start + PAGE_SIZE * 2;
        let runs = read_resident_pages(pid, start, end).unwrap();
        assert_eq!(runs, vec![(start, PAGE_SIZE * 2)]);
        drop(buf);

        // SigBlk on self should parse cleanly.
        let _sigblk = parse_status_sigblk(pid).unwrap();

        // Inspect FDs on self should include stdin/stdout/stderr or at least one FD.
        let fds = inspect_fds(pid).unwrap();
        assert!(!fds.is_empty());
    }

    #[test]
    fn parse_special_fdinfo_helpers() {
        assert_eq!(
            parse_eventfd_fdinfo("pos:\t0\nflags:\t02\neventfd-count:               2a\n"),
            Some(0x2a)
        );

        let tfd_text = "pos:\t0
flags:\t02000002
clockid: 1
ticks: 0
settime flags: 00
it_value: (2, 500000000)
it_interval: (1, 0)
";
        let tfd = parse_timerfd_fdinfo(tfd_text).unwrap();
        assert_eq!(tfd.clock_id, 1);
        assert_eq!((tfd.value_sec, tfd.value_nsec), (2, 500_000_000));
        assert_eq!((tfd.interval_sec, tfd.interval_nsec), (1, 0));

        let ep_text = "pos:\t0
flags:\t02000002
tfd:        7 events:       19 data:     deadbeef00000001  pos:0 ino:1234
tfd:        9 events:       1d data:     0000000000000002  pos:0 ino:5678
";
        let eps = parse_epoll_fdinfo(ep_text);
        assert_eq!(eps.len(), 2);
        assert_eq!(eps[0].target_fd, 7);
        assert_eq!(eps[0].events, 0x19);
        assert_eq!(eps[0].data, 0xdead_beef_0000_0001);
        assert_eq!(eps[1].target_fd, 9);
        assert_eq!(eps[1].events, 0x1d);
        assert_eq!(eps[1].data, 2);
    }

    #[test]
    fn live_list_threads_contains_self() {
        let pid = std::process::id() as i32;
        let tids = list_threads(pid).unwrap();
        assert!(tids.contains(&pid));
    }
}
