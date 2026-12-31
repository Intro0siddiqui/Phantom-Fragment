use crate::commands::CommandContext;
use crate::session::{FragmentStore, SessionState, session_is_alive};
use crate::ui::print_header;
use colored::*;
use nix::errno::Errno;
use nix::sys::signal::{self, Signal};
use nix::unistd::Pid;
use std::fs;

const PID_START_TOLERANCE_SECS: u64 = 10;

/// Validate that a u32 PID can safely be converted to a positive `nix::unistd::Pid`.
///
/// Prevents negative values (which broadcast signals to process groups or all
/// processes) and `0` (which signals the caller's process group).
pub(crate) fn validate_pid(pid: u32) -> Option<Pid> {
    if pid > 0 && pid <= i32::MAX as u32 {
        Some(Pid::from_raw(pid as i32))
    } else {
        None
    }
}

/// Parse field 22 (process starttime in clock ticks since boot) from `/proc/<pid>/stat`.
///
/// Handles comm fields containing spaces and/or parentheses by splitting after the last `')'`.
fn parse_proc_stat_start_ticks(stat_content: &str) -> Option<u64> {
    let (_, after_comm) = stat_content.rsplit_once(')')?;
    // Fields after ')' start at field 3 (state), so field 22 (starttime) is index 19.
    after_comm.split_whitespace().nth(19)?.parse::<u64>().ok()
}

/// Parse boot time (`btime`, Unix epoch seconds) from `/proc/stat`.
fn parse_proc_btime(proc_stat: &str) -> Option<u64> {
    proc_stat
        .lines()
        .find_map(|line| line.strip_prefix("btime "))?
        .trim()
        .parse::<u64>()
        .ok()
}

fn process_start_time_secs(pid: u32) -> Option<u64> {
    let stat_content = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let start_ticks = parse_proc_stat_start_ticks(&stat_content)?;
    let proc_stat = fs::read_to_string("/proc/stat").ok()?;
    let btime = parse_proc_btime(&proc_stat)?;
    let clk_tck = nix::unistd::sysconf(nix::unistd::SysconfVar::CLK_TCK)
        .ok()
        .flatten()
        .filter(|&v| v > 0)
        .unwrap_or(100) as u64;
    Some(btime.saturating_add(start_ticks / clk_tck))
}

/// Returns `true` if `/proc/<pid>/stat` indicates the process started strictly after
/// `reference_epoch_secs + PID_START_TOLERANCE_SECS`, which indicates PID reuse.
pub(crate) fn is_pid_reused(pid: u32, reference_epoch_secs: u64) -> bool {
    match process_start_time_secs(pid) {
        Some(start_secs) => start_secs > reference_epoch_secs.saturating_add(PID_START_TOLERANCE_SECS),
        None => false,
    }
}

/// Validate PID bounds and check for PID reuse before delivering a signal.
///
/// Returns `Ok(true)` if the signal was delivered, `Ok(false)` if skipped
/// (invalid PID, reused PID, or process already exited with `ESRCH`).
pub(crate) fn send_validated_signal(
    pid: u32,
    reference_epoch_secs: u64,
    signal: Signal,
) -> anyhow::Result<bool> {
    let Some(nix_pid) = validate_pid(pid) else {
        eprintln!(
            "  {} Invalid PID {} (must be in 1..={}), skipping signal",
            "Warning:".yellow(),
            pid,
            i32::MAX
        );
        return Ok(false);
    };

    if is_pid_reused(pid, reference_epoch_secs) {
        eprintln!(
            "  {} PID {} appears to have been reused by a newer process, skipping signal",
            "Warning:".yellow(),
            pid
        );
        return Ok(false);
    }

    match signal::kill(nix_pid, signal) {
        Ok(()) => Ok(true),
        Err(Errno::ESRCH) => Ok(false),
        Err(e) => Err(anyhow::anyhow!("Failed to signal PID {pid}: {e}")),
    }
}

/// Send a stop signal to a live fragment via its supervisor daemon socket when
/// reachable, falling back to a PID-validated host signal.
pub(crate) fn signal_fragment(
    meta: &crate::session::SessionMeta,
    force: bool,
) -> anyhow::Result<()> {
    let sig_num = if force { libc::SIGKILL } else { libc::SIGTERM };
    if !meta.socket.as_os_str().is_empty()
        && let Ok(mut stream) = std::os::unix::net::UnixStream::connect(&meta.socket)
    {
        let mut payload = vec![sig_num as u8];
        payload.extend_from_slice(meta.name.as_bytes());
        let msg = crate::daemon::Message::new(crate::daemon::MessageType::Signal, payload);
        if crate::daemon::write_message(&mut stream, &msg).is_ok() {
            return Ok(());
        }
    }

    if meta.command_pid > 0 {
        let ref_ts = meta.last_started_at.max(meta.created_at);
        let sig = if force { Signal::SIGKILL } else { Signal::SIGTERM };
        let _ = send_validated_signal(meta.command_pid, ref_ts, sig)?;
    }

    Ok(())
}

#[derive(clap::Args, Debug, Clone)]
pub struct StopArgs {
    /// Fragment name
    pub name: String,
    /// Force stop (SIGKILL)
    #[arg(short, long)]
    pub force: bool,
    /// Shutdown timeout
    #[arg(long, default_value = "10s")]
    pub timeout: String,
}

pub fn exec(ctx: CommandContext<'_>, args: StopArgs) -> anyhow::Result<()> {
    let CommandContext { store, .. } = ctx;
    FragmentStore::validate_name(&args.name)?;

    let fragment = store
        .load(&args.name)?
        .ok_or_else(|| anyhow::anyhow!("Fragment '{}' not found", args.name))?;

    print_header(&format!("Stopping fragment: {}", args.name));

    if !session_is_alive(&fragment) {
        println!("  {} Fragment is not running", "Note:".yellow());
        return Ok(());
    }

    let _ = store.update(&args.name, |m| {
        m.stop_requested = true;
    });

    if args.force {
        println!(
            "  {} Force stop (SIGKILL) PID {}",
            "→".yellow(),
            fragment.command_pid
        );
    } else {
        println!(
            "  {} Sending SIGTERM to PID {}",
            "→".yellow(),
            fragment.command_pid
        );
    }

    signal_fragment(&fragment, args.force)?;

    let _ = store.update(&args.name, |m| {
        m.state = SessionState::Dead;
        m.stop_requested = true;
    });

    println!(
        "{} Fragment stopped (timeout: {})",
        "✓".green().bold(),
        args.timeout
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_validate_pid_bounds() {
        assert!(validate_pid(0).is_none());
        assert_eq!(validate_pid(1), Some(Pid::from_raw(1)));
        assert_eq!(
            validate_pid(i32::MAX as u32),
            Some(Pid::from_raw(i32::MAX))
        );
        assert!(validate_pid(i32::MAX as u32 + 1).is_none());
        assert!(validate_pid(u32::MAX).is_none());
    }

    #[test]
    fn test_parse_proc_stat_start_ticks_with_spaces_and_parens() {
        // 1=pid 2=(comm with (parens)) 3=S 4..21=18 fields 22=987654
        let sample = "42 (my (weird) proc) S 1 42 42 0 -1 4194304 100 0 0 0 1 2 0 0 20 0 1 0 987654 12345 10";
        assert_eq!(parse_proc_stat_start_ticks(sample), Some(987654));
    }

    #[test]
    fn test_parse_proc_btime() {
        let sample = "cpu 1 2 3 4\nbtime 1700000000\nprocesses 42\n";
        assert_eq!(parse_proc_btime(sample), Some(1700000000));
    }
}
