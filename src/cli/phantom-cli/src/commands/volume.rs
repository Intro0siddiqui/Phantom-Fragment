use anyhow::Result;
use colored::*;
use std::time::{SystemTime, UNIX_EPOCH};

/// Format Unix epoch seconds as a UTC ISO-8601 timestamp (`YYYY-MM-DDTHH:MM:SSZ`).
///
/// Uses Howard Hinnant's `civil_from_days` algorithm with pure integer arithmetic.
pub(crate) fn format_utc_iso8601(unix_secs: u64) -> String {
    let secs_of_day = unix_secs % 86_400;
    let days = (unix_secs / 86_400) as i64;

    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };

    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        year, month, day, hour, minute, second
    )
}

fn current_utc_timestamp() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    format_utc_iso8601(secs)
}

fn is_time_only(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 8
        && b[2] == b':'
        && b[5] == b':'
        && b[0].is_ascii_digit()
        && b[1].is_ascii_digit()
        && b[3].is_ascii_digit()
        && b[4].is_ascii_digit()
        && b[6].is_ascii_digit()
        && b[7].is_ascii_digit()
}

fn normalize_inspect_timestamp(content: &str, fallback_unix_secs: Option<u64>) -> String {
    let Ok(mut val) = serde_json::from_str::<serde_json::Value>(content) else {
        return content.to_string();
    };

    if let Some(obj) = val.as_object_mut()
        && let Some(created_at) = obj.get("created_at")
    {
        if let Some(ts) = created_at.as_u64() {
            obj.insert(
                "created_at".to_string(),
                serde_json::Value::String(format_utc_iso8601(ts)),
            );
            return val.to_string();
        }
        if let Some(s) = created_at.as_str()
            && is_time_only(s)
            && let Some(ts) = fallback_unix_secs
        {
            obj.insert(
                "created_at".to_string(),
                serde_json::Value::String(format_utc_iso8601(ts)),
            );
            return val.to_string();
        }
    }

    content.to_string()
}

#[derive(clap::Subcommand, Debug, Clone)]
pub enum VolumeCommands {
    /// Create a new volume
    Create {
        /// Volume name
        name: String,
        /// Driver type (overlay, cas)
        #[arg(long, default_value = "overlay")]
        driver: String,
    },
    /// List all volumes
    List {
        /// Quiet output (names only)
        #[arg(short, long)]
        quiet: bool,
    },
    /// Show volume details
    Inspect {
        /// Volume name
        name: String,
    },
    /// Remove a volume
    Remove {
        /// Volume name
        name: String,
        /// Force removal
        #[arg(short, long)]
        force: bool,
    },
    /// Remove unused volumes
    Prune {
        /// Force without confirmation
        #[arg(short, long)]
        force: bool,
    },
}

use crate::commands::CommandContext;

#[derive(Debug, Clone)]
#[cfg(feature = "docker-api")]
pub(crate) struct VolumeRecord {
    pub name: String,
    pub driver: String,
    pub created_at: String,
    pub mountpoint: std::path::PathBuf,
}

#[cfg(feature = "docker-api")]
fn read_volume_record(volume_dir: &std::path::Path, name: &str) -> Result<Option<VolumeRecord>> {
    let meta_path = volume_dir.join(name).join("volume.json");
    if !meta_path.exists() {
        return Ok(None);
    }
    let content = std::fs::read_to_string(&meta_path)?;
    let fallback_unix = std::fs::metadata(&meta_path)
        .ok()
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs());
    let normalized = normalize_inspect_timestamp(&content, fallback_unix);
    let val: serde_json::Value = serde_json::from_str(&normalized).unwrap_or_default();
    let driver = val["driver"].as_str().unwrap_or("local").to_string();
    let created_at = val["created_at"].as_str().unwrap_or("").to_string();
    Ok(Some(VolumeRecord {
        name: name.to_string(),
        driver,
        created_at,
        mountpoint: volume_dir.join(name),
    }))
}

#[cfg(feature = "docker-api")]
pub(crate) fn list_volumes(volume_dir: &std::path::Path) -> Result<Vec<VolumeRecord>> {
    if !volume_dir.exists() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for entry in std::fs::read_dir(volume_dir)? {
        let entry = entry?;
        if !entry.path().join("volume.json").exists() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        if let Some(rec) = read_volume_record(volume_dir, &name)? {
            out.push(rec);
        }
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(out)
}

#[cfg(feature = "docker-api")]
pub(crate) fn create_volume(
    volume_dir: &std::path::Path,
    name: &str,
    driver: &str,
) -> Result<VolumeRecord> {
    validate_volume_name(name)?;
    std::fs::create_dir_all(volume_dir)?;
    let vol_path = volume_dir.join(name);
    match std::fs::create_dir(&vol_path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            anyhow::bail!("Volume '{}' already exists", name);
        }
        Err(e) => return Err(e.into()),
    }
    let created_at = current_utc_timestamp();
    let meta = serde_json::json!({
        "name": name,
        "driver": driver,
        "created_at": created_at,
    });
    std::fs::write(vol_path.join("volume.json"), meta.to_string())?;
    Ok(VolumeRecord {
        name: name.to_string(),
        driver: driver.to_string(),
        created_at,
        mountpoint: vol_path,
    })
}

#[cfg(feature = "docker-api")]
pub(crate) fn inspect_volume(volume_dir: &std::path::Path, name: &str) -> Result<Option<VolumeRecord>> {
    validate_volume_name(name)?;
    read_volume_record(volume_dir, name)
}

#[cfg(feature = "docker-api")]
pub(crate) fn remove_volume(volume_dir: &std::path::Path, name: &str) -> Result<bool> {
    validate_volume_name(name)?;
    let vol_path = volume_dir.join(name);
    if !vol_path.exists() {
        return Ok(false);
    }
    std::fs::remove_dir_all(&vol_path)?;
    Ok(true)
}

const VOLUME_LEASE_FILE: &str = ".in-use.lock";

/// Acquire a shared advisory lock on a named volume for the duration of an active
/// cold run so `phantom volume prune` never deletes a mounted volume.
/// The kernel automatically releases the lock on process exit or SIGKILL.
pub fn acquire_volume_lease(volumes_dir: &std::path::Path, volume_name: &str) -> Result<std::fs::File> {
    validate_volume_name(volume_name)?;
    let vol_path = volumes_dir.join(volume_name);
    let lock_path = vol_path.join(VOLUME_LEASE_FILE);
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)?;
    file.lock_shared()?;
    Ok(file)
}

/// Attempt a non-blocking exclusive lock on a volume's lease file.
/// Returns `None` if an active cold run currently holds a shared lease.
fn try_lock_volume_exclusive(vol_path: &std::path::Path) -> Option<std::fs::File> {
    let lock_path = vol_path.join(VOLUME_LEASE_FILE);
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)
        .ok()?;
    match file.try_lock() {
        Ok(()) => Some(file),
        Err(std::fs::TryLockError::WouldBlock) => None,
        Err(_) => None,
    }
}

pub fn validate_volume_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name.len() > 255
        || name.starts_with('.')
        || name.contains('/')
        || name.contains('\\')
        || name.contains('\0')
        || name.contains("..")
    {
        anyhow::bail!(
            "Invalid volume name '{}': must be 1..=255 bytes and not contain path separators, NUL, '..', or start with '.'",
            name
        );
    }
    Ok(())
}

pub async fn exec(ctx: CommandContext<'_>, command: VolumeCommands) -> Result<()> {
    let CommandContext { paths, .. } = ctx;
    let volume_dir = paths.volumes();

    match command {
        VolumeCommands::Create { name, driver } => {
            validate_volume_name(&name)?;
            std::fs::create_dir_all(&volume_dir)?;
            let vol_path = volume_dir.join(&name);
            match std::fs::create_dir(&vol_path) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    anyhow::bail!("Volume '{}' already exists", name);
                }
                Err(e) => return Err(e.into()),
            }
            let meta = serde_json::json!({
                "name": name,
                "driver": driver,
                "created_at": current_utc_timestamp(),
            });
            std::fs::write(vol_path.join("volume.json"), meta.to_string())?;
            println!(
                "{} Created volume '{}' ({})",
                "✓".green().bold(),
                name.cyan(),
                driver
            );
        }
        VolumeCommands::List { quiet } => {
            std::fs::create_dir_all(&volume_dir)?;
            let mut volumes: Vec<String> = Vec::new();
            for entry in std::fs::read_dir(&volume_dir)? {
                let entry = entry?;
                if entry.path().join("volume.json").exists() {
                    volumes.push(entry.file_name().to_string_lossy().to_string());
                }
            }
            if volumes.is_empty() {
                println!("No volumes found");
            } else if quiet {
                for v in volumes {
                    println!("{}", v);
                }
            } else {
                println!("{}", "Volumes".cyan().bold());
                println!("{}", "─".repeat(40).dimmed());
                for v in volumes {
                    println!("  {} {}", "•".cyan(), v);
                }
            }
        }
        VolumeCommands::Inspect { name } => {
            validate_volume_name(&name)?;
            let vol_path = volume_dir.join(&name).join("volume.json");
            if !vol_path.exists() {
                anyhow::bail!("Volume '{}' not found", name);
            }
            let content = std::fs::read_to_string(&vol_path)?;
            let fallback_unix = std::fs::metadata(&vol_path)
                .ok()
                .and_then(|m| m.modified().ok())
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_secs());
            println!("{}", normalize_inspect_timestamp(&content, fallback_unix));
        }
        VolumeCommands::Remove { name, force } => {
            validate_volume_name(&name)?;
            let vol_path = volume_dir.join(&name);
            if !vol_path.exists() {
                anyhow::bail!("Volume '{}' not found", name);
            }
            if !force {
                print!("Remove volume '{}'? [y/N] ", name);
                std::io::Write::flush(&mut std::io::stdout())?;
                let mut input = String::new();
                std::io::stdin().read_line(&mut input)?;
                if !input.trim().eq_ignore_ascii_case("y") {
                    println!("Aborted.");
                    return Ok(());
                }
            }
            std::fs::remove_dir_all(&vol_path)?;
            println!("{} Removed volume '{}'", "✓".green(), name);
        }
        VolumeCommands::Prune { force } => {
            std::fs::create_dir_all(&volume_dir)?;
            let mut active_names: std::collections::HashSet<String> =
                std::collections::HashSet::new();

            let store = crate::session::FragmentStore::new();
            let sessions = store.list()?;
            for meta in sessions {
                if !matches!(meta.state, crate::session::SessionState::Dead) {
                    for vol in meta.volumes {
                        if let Some(name) = vol.volume_name {
                            active_names.insert(name);
                        }
                    }
                }
            }

            let mut removed = 0;
            let mut skipped = 0;
            for entry in std::fs::read_dir(&volume_dir)? {
                let entry = entry?;
                let path = entry.path();
                if !entry.file_type()?.is_dir()
                    || !std::fs::symlink_metadata(path.join("volume.json"))
                        .is_ok_and(|m| m.is_file())
                {
                    continue;
                }
                let vol_name = entry.file_name().to_string_lossy().to_string();
                if active_names.contains(&vol_name) {
                    skipped += 1;
                    continue;
                }
                let Some(_exclusive_lease) = try_lock_volume_exclusive(&path) else {
                    skipped += 1;
                    continue;
                };
                if !force {
                    println!("Would remove: {}", vol_name);
                } else {
                    std::fs::remove_dir_all(&path)?;
                    removed += 1;
                }
            }
            if force {
                println!(
                    "{} Removed {} unused volumes (skipped {} in-use)",
                    "✓".green(),
                    removed,
                    skipped
                );
            } else {
                println!("Use --force to actually remove volumes");
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn volume_lease_blocks_exclusive_prune_lock_until_dropped() {
        let dir = tempfile::tempdir().unwrap();
        let vol_dir = dir.path().join("coldvol");
        std::fs::create_dir_all(&vol_dir).unwrap();

        let lease = acquire_volume_lease(dir.path(), "coldvol").unwrap();
        assert!(try_lock_volume_exclusive(&vol_dir).is_none());
        drop(lease);
        assert!(try_lock_volume_exclusive(&vol_dir).is_some());
    }

    #[test]
    fn format_utc_iso8601_epoch_zero() {
        assert_eq!(format_utc_iso8601(0), "1970-01-01T00:00:00Z");
    }

    #[test]
    fn format_utc_iso8601_leap_year() {
        assert_eq!(format_utc_iso8601(1_709_210_096), "2024-02-29T12:34:56Z");
    }

    #[test]
    fn format_utc_iso8601_2026_timestamp() {
        assert_eq!(format_utc_iso8601(1_798_272_000), "2026-12-26T08:00:00Z");
    }

    #[test]
    fn normalize_inspect_timestamp_upgrades_legacy_time_only() {
        let raw = r#"{"name":"data","driver":"overlay","created_at":"12:34:56"}"#;
        let normalized = normalize_inspect_timestamp(raw, Some(1_798_272_000));
        let parsed: serde_json::Value = serde_json::from_str(&normalized).unwrap();
        assert_eq!(parsed["created_at"], "2026-12-26T08:00:00Z");
    }

    #[test]
    fn normalize_inspect_timestamp_preserves_full_iso8601() {
        let raw = r#"{"name":"data","driver":"overlay","created_at":"2026-12-26T08:00:00Z"}"#;
        assert_eq!(normalize_inspect_timestamp(raw, Some(0)), raw);
    }

    #[test]
    fn normalize_inspect_timestamp_formats_numeric_epoch() {
        let raw = r#"{"name":"data","driver":"overlay","created_at":1709210096}"#;
        let normalized = normalize_inspect_timestamp(raw, None);
        let parsed: serde_json::Value = serde_json::from_str(&normalized).unwrap();
        assert_eq!(parsed["created_at"], "2024-02-29T12:34:56Z");
    }
}
