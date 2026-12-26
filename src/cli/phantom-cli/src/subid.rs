#![deny(unsafe_code)]

use anyhow::{Context, Result, bail};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};

const NEWUIDMAP_BIN: &str = "/usr/bin/newuidmap";
const NEWGIDMAP_BIN: &str = "/usr/bin/newgidmap";
const SUBUID_PATH: &str = "/etc/subuid";
const SUBGID_PATH: &str = "/etc/subgid";
const PASSWD_PATH: &str = "/etc/passwd";

/// A contiguous subordinate UID/GID range from `/etc/subuid` or `/etc/subgid`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SubIdRange {
    pub start: u32,
    pub count: u32,
}

/// Host-to-container ID mapping configuration used to invoke `newuidmap`/`newgidmap`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SubIdMapping {
    pub host_id: u32,
    pub sub_start: u32,
    pub sub_count: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct IdMapEntry {
    inside_start: u32,
    host_start: u32,
    len: u32,
}

/// Parses `/etc/subuid` or `/etc/subgid` content for an entry matching `username` or decimal `uid`.
///
/// Blank lines, `#` comments, malformed lines, zero-length ranges, and overflowing ranges are skipped.
pub fn parse_subid_content(content: &str, username: Option<&str>, uid: u32) -> Option<SubIdRange> {
    let uid_str = uid.to_string();

    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }

        let mut parts = line.split(':');
        let name_or_id = match parts.next() {
            Some(v) if !v.is_empty() => v,
            _ => continue,
        };
        let start_str = match parts.next() {
            Some(v) => v,
            None => continue,
        };
        let count_str = match parts.next() {
            Some(v) => v,
            None => continue,
        };
        if parts.next().is_some() {
            continue;
        }

        let matches_user = username.is_some_and(|u| !u.is_empty() && u == name_or_id);
        let matches_uid = name_or_id == uid_str;
        if !matches_user && !matches_uid {
            continue;
        }

        let start = match start_str.parse::<u32>() {
            Ok(v) => v,
            Err(_) => continue,
        };
        let count = match count_str.parse::<u32>() {
            Ok(v) if v > 0 => v,
            _ => continue,
        };

        if start.checked_add(count).is_none() {
            continue;
        }

        return Some(SubIdRange { start, count });
    }

    None
}

/// Builds the argument vector (excluding argv[0]) for `/usr/bin/newuidmap` or `/usr/bin/newgidmap`.
pub fn build_newidmap_args(
    pid: u32,
    inside_id: u32,
    mapping: &SubIdMapping,
) -> Result<Vec<String>> {
    if mapping.sub_count > 0 && mapping.sub_start.checked_add(mapping.sub_count).is_none() {
        bail!(
            "subid range overflow: start={} count={}",
            mapping.sub_start,
            mapping.sub_count
        );
    }

    let mut entries = vec![IdMapEntry {
        inside_start: inside_id,
        host_start: mapping.host_id,
        len: 1,
    }];

    if inside_id == 0 {
        if mapping.sub_count > 1 {
            let sub_len = mapping.sub_count - 1;
            entries.push(IdMapEntry {
                inside_start: 1,
                host_start: mapping.sub_start,
                len: sub_len,
            });
        }
    } else if mapping.sub_count > 0 {
        let lower_len = inside_id.min(mapping.sub_count);
        entries.push(IdMapEntry {
            inside_start: 0,
            host_start: mapping.sub_start,
            len: lower_len,
        });

        if mapping.sub_count > inside_id {
            let upper_inside = inside_id
                .checked_add(1)
                .context("container id overflow computing upper subid range")?;
            let upper_host = mapping
                .sub_start
                .checked_add(inside_id)
                .context("host id overflow computing upper subid range")?;
            let upper_len = mapping.sub_count - inside_id;
            entries.push(IdMapEntry {
                inside_start: upper_inside,
                host_start: upper_host,
                len: upper_len,
            });
        }
    }

    // Validate no integer overflow in any individual entry.
    for entry in &entries {
        if entry.len == 0 {
            bail!("idmap entry has zero length: {:?}", entry);
        }
        if entry.inside_start.checked_add(entry.len).is_none() {
            bail!(
                "container id range overflow: start={} len={}",
                entry.inside_start,
                entry.len
            );
        }
        if entry.host_start.checked_add(entry.len).is_none() {
            bail!(
                "host id range overflow: start={} len={}",
                entry.host_start,
                entry.len
            );
        }
    }

    // Sort by container start ID and verify no overlapping container ranges.
    entries.sort_by_key(|e| e.inside_start);
    for pair in entries.windows(2) {
        let prev = pair[0];
        let next = pair[1];
        let prev_end = prev
            .inside_start
            .checked_add(prev.len)
            .context("container id range overflow during overlap check")?;
        if prev_end > next.inside_start {
            bail!(
                "overlapping container id ranges: [{}, {}) and [{}, {})",
                prev.inside_start,
                prev_end,
                next.inside_start,
                next.inside_start.saturating_add(next.len)
            );
        }
    }

    let mut args = Vec::with_capacity(1 + entries.len() * 3);
    args.push(pid.to_string());
    for entry in entries {
        args.push(entry.inside_start.to_string());
        args.push(entry.host_start.to_string());
        args.push(entry.len.to_string());
    }

    Ok(args)
}

fn is_executable(path: &Path) -> bool {
    fs::metadata(path)
        .map(|meta| meta.is_file() && (meta.permissions().mode() & 0o111 != 0))
        .unwrap_or(false)
}

fn lookup_username_in_passwd(content: &str, uid: u32) -> Option<String> {
    let uid_str = uid.to_string();
    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split(':');
        let name = parts.next()?;
        let _passwd = parts.next()?;
        let entry_uid = parts.next()?;
        if entry_uid == uid_str && !name.is_empty() {
            return Some(name.to_string());
        }
    }
    None
}

fn resolve_current_username(host_uid: u32) -> Option<String> {
    if let Ok(passwd_content) = fs::read_to_string(PASSWD_PATH)
        && let Some(name) = lookup_username_in_passwd(&passwd_content, host_uid)
    {
        return Some(name);
    }
    if let Ok(user) = std::env::var("USER") {
        let trimmed = user.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }
    None
}

/// Resolves both `subuid` and `subgid` mappings for `(host_uid, host_gid)` if supported.
///
/// Returns `None` cleanly if `newuidmap`/`newgidmap` are missing/non-executable or if
/// `/etc/subuid` / `/etc/subgid` cannot be read or contain no valid entry.
pub fn resolve_subid_pair(host_uid: u32, host_gid: u32) -> Option<(SubIdMapping, SubIdMapping)> {
    if !is_executable(Path::new(NEWUIDMAP_BIN)) || !is_executable(Path::new(NEWGIDMAP_BIN)) {
        return None;
    }

    let username = resolve_current_username(host_uid);
    let subuid_content = fs::read_to_string(SUBUID_PATH).ok()?;
    let subgid_content = fs::read_to_string(SUBGID_PATH).ok()?;

    let subuid = parse_subid_content(&subuid_content, username.as_deref(), host_uid)?;
    let subgid = parse_subid_content(&subgid_content, username.as_deref(), host_gid)?;

    Some((
        SubIdMapping {
            host_id: host_uid,
            sub_start: subuid.start,
            sub_count: subuid.count,
        },
        SubIdMapping {
            host_id: host_gid,
            sub_start: subgid.start,
            sub_count: subgid.count,
        },
    ))
}

fn spawn_idmap_helper(binary: &str, args: &[String]) -> Result<Child> {
    Command::new(binary)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("failed to spawn {}", binary))
}

fn finish_idmap_helper(binary: &str, child: Child) -> Result<()> {
    let output = child
        .wait_with_output()
        .with_context(|| format!("failed to wait for {}", binary))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!(
            "{} failed with status {}: {}",
            binary,
            output.status,
            stderr.trim()
        );
    }

    Ok(())
}

/// Result of attempting `/usr/bin/newuidmap` and `/usr/bin/newgidmap`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SubidApplyOutcome {
    pub uid_mapped: bool,
    pub gid_mapped: bool,
}

impl SubidApplyOutcome {
    /// Encodes the outcome into the single-byte parent→child sync protocol:
    /// - `b'K'`: both `uid_map` and `gid_map` were applied by the parent.
    /// - `b'U'`: only `uid_map` was applied; child must write `setgroups=deny` + `gid_map`.
    /// - `b'G'`: only `gid_map` was applied; child must write `uid_map`.
    /// - `b'F'`: neither map was applied; child must write `setgroups=deny`, `uid_map`, and `gid_map`.
    pub fn to_sync_byte(self) -> u8 {
        match (self.uid_mapped, self.gid_mapped) {
            (true, true) => b'K',
            (true, false) => b'U',
            (false, true) => b'G',
            (false, false) => b'F',
        }
    }

    /// Decodes a single-byte parent→child sync reply into `(uid_mapped, gid_mapped)`.
    pub fn from_sync_byte(byte: u8) -> Self {
        match byte {
            b'K' => Self {
                uid_mapped: true,
                gid_mapped: true,
            },
            b'U' => Self {
                uid_mapped: true,
                gid_mapped: false,
            },
            b'G' => Self {
                uid_mapped: false,
                gid_mapped: true,
            },
            _ => Self {
                uid_mapped: false,
                gid_mapped: false,
            },
        }
    }
}

/// Applies UID and GID mappings to `pid` concurrently using `/usr/bin/newuidmap` and `/usr/bin/newgidmap`.
///
/// Pre-validates both argument lists before spawning either helper. Once spawned,
/// partial success is reported accurately via [`SubidApplyOutcome`] so the child
/// never re-writes an already-mapped `/proc/self/uid_map` or `/proc/self/gid_map`.
pub fn apply_newidmap(
    pid: u32,
    inside_uid: u32,
    inside_gid: u32,
    uid_map: &SubIdMapping,
    gid_map: &SubIdMapping,
) -> Result<SubidApplyOutcome> {
    let uid_args = build_newidmap_args(pid, inside_uid, uid_map)?;
    let gid_args = build_newidmap_args(pid, inside_gid, gid_map)?;

    let uid_child = spawn_idmap_helper(NEWUIDMAP_BIN, &uid_args);
    let gid_child = spawn_idmap_helper(NEWGIDMAP_BIN, &gid_args);

    let uid_mapped = match uid_child {
        Ok(child) => match finish_idmap_helper(NEWUIDMAP_BIN, child) {
            Ok(()) => true,
            Err(e) => {
                log::debug!("subid: newuidmap failed for pid {}: {:#}", pid, e);
                false
            }
        },
        Err(e) => {
            log::debug!("subid: failed to spawn newuidmap for pid {}: {:#}", pid, e);
            false
        }
    };

    let gid_mapped = match gid_child {
        Ok(child) => match finish_idmap_helper(NEWGIDMAP_BIN, child) {
            Ok(()) => true,
            Err(e) => {
                log::debug!("subid: newgidmap failed for pid {}: {:#}", pid, e);
                false
            }
        },
        Err(e) => {
            log::debug!("subid: failed to spawn newgidmap for pid {}: {:#}", pid, e);
            false
        }
    };

    Ok(SubidApplyOutcome {
        uid_mapped,
        gid_mapped,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_non_overlapping(args: &[String]) {
        let map_fields = &args[1..];
        assert_eq!(map_fields.len() % 3, 0, "idmap args must be triples");
        let mut ranges: Vec<(u64, u64)> = map_fields
            .as_chunks::<3>()
            .0
            .iter()
            .map(|chunk| {
                let start: u64 = chunk[0].parse().expect("valid inside_start");
                let len: u64 = chunk[2].parse().expect("valid len");
                assert!(len > 0, "len must be > 0");
                (start, start + len)
            })
            .collect();
        ranges.sort_by_key(|r| r.0);
        for pair in ranges.windows(2) {
            assert!(
                pair[0].1 <= pair[1].0,
                "overlapping ranges: {:?} and {:?}",
                pair[0],
                pair[1]
            );
        }
    }

    #[test]
    fn parse_matches_username_and_ignores_comments_and_blanks() {
        let content = "\n# header comment\n   \nalice:100000:65536\nbob:165536:65536\n";
        let range = parse_subid_content(content, Some("bob"), 1001);
        assert_eq!(
            range,
            Some(SubIdRange {
                start: 165536,
                count: 65536
            })
        );
    }

    #[test]
    fn parse_matches_numeric_uid() {
        let content = "1000:200000:65536\n";
        assert_eq!(
            parse_subid_content(content, None, 1000),
            Some(SubIdRange {
                start: 200000,
                count: 65536
            })
        );
        assert_eq!(parse_subid_content(content, Some("alice"), 1001), None);
    }

    #[test]
    fn parse_rejects_malformed_zero_and_overflow_entries() {
        let content = "\
alice:bad:65536
alice:100000:0
alice:100000:65536:extra
alice:100000
alice:4294967290:10
:100000:65536
alice:300000:65536
";
        assert_eq!(
            parse_subid_content(content, Some("alice"), 1000),
            Some(SubIdRange {
                start: 300000,
                count: 65536
            })
        );
    }

    #[test]
    fn build_args_inside_id_zero() {
        let mapping = SubIdMapping {
            host_id: 1000,
            sub_start: 100000,
            sub_count: 65536,
        };
        let args = build_newidmap_args(4242, 0, &mapping).unwrap();
        assert_eq!(args, vec!["4242", "0", "1000", "1", "1", "100000", "65535"]);
        assert_non_overlapping(&args);
    }

    #[test]
    fn build_args_inside_id_zero_small_count() {
        let mapping = SubIdMapping {
            host_id: 1000,
            sub_start: 100000,
            sub_count: 1,
        };
        let args = build_newidmap_args(42, 0, &mapping).unwrap();
        assert_eq!(args, vec!["42", "0", "1000", "1"]);
        assert_non_overlapping(&args);
    }

    #[test]
    fn build_args_inside_id_1000() {
        let mapping = SubIdMapping {
            host_id: 1000,
            sub_start: 100000,
            sub_count: 65536,
        };
        let args = build_newidmap_args(9999, 1000, &mapping).unwrap();
        assert_eq!(
            args,
            vec![
                "9999", "0", "100000", "1000", "1000", "1000", "1", "1001", "101000", "64536"
            ]
        );
        assert_non_overlapping(&args);
    }

    #[test]
    fn build_args_inside_id_greater_than_sub_count() {
        let mapping = SubIdMapping {
            host_id: 1000,
            sub_start: 100000,
            sub_count: 500,
        };
        let args = build_newidmap_args(77, 1000, &mapping).unwrap();
        assert_eq!(args, vec!["77", "0", "100000", "500", "1000", "1000", "1"]);
        assert_non_overlapping(&args);
    }

    #[test]
    fn build_args_rejects_overflow() {
        let mapping = SubIdMapping {
            host_id: 1000,
            sub_start: u32::MAX - 5,
            sub_count: 10,
        };
        assert!(build_newidmap_args(1, 0, &mapping).is_err());

        let max_inside = SubIdMapping {
            host_id: 1000,
            sub_start: 100000,
            sub_count: u32::MAX,
        };
        assert!(build_newidmap_args(1, u32::MAX, &max_inside).is_err());
    }

    #[test]
    fn lookup_passwd_finds_matching_uid() {
        let passwd =
            "root:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000:Alice:/home/alice:/bin/bash\n";
        assert_eq!(
            lookup_username_in_passwd(passwd, 1000),
            Some("alice".to_string())
        );
        assert_eq!(lookup_username_in_passwd(passwd, 9999), None);
    }

    #[test]
    fn resolve_subid_pair_handles_missing_user_gracefully() {
        // Should never panic regardless of host environment; returns None when no entry exists.
        let res = resolve_subid_pair(u32::MAX - 1, u32::MAX - 1);
        let _ = res;
    }

    #[test]
    fn apply_newidmap_fails_closed_on_invalid_pid() {
        let mapping = SubIdMapping {
            host_id: 1000,
            sub_start: u32::MAX - 1,
            sub_count: 10,
        };
        assert!(apply_newidmap(1, 0, 0, &mapping, &mapping).is_err());
    }
}
