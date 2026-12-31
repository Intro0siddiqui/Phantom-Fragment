use anyhow::{Context, Result};
use colored::*;
use tokio_stream::StreamExt;

use crate::commands::CommandContext;
use crate::io_utils::{follow_file_from, get_log_path, strip_timestamp, tail_file};
use crate::session::{FragmentStore, session_is_alive};

#[derive(clap::Args, Clone, Debug)]
pub struct LogsArgs {
    #[arg(help = "Fragment or session name")]
    pub name: String,

    #[arg(short = 'n', long, help = "Number of lines to show from the end")]
    pub tail: Option<usize>,

    #[arg(short, long, help = "Follow log output in real-time")]
    pub follow: bool,

    #[arg(short, long, help = "Show timestamps")]
    pub timestamps: bool,
}

pub async fn exec(_ctx: CommandContext<'_>, args: LogsArgs) -> Result<()> {
    let log_path = get_log_path(&args.name);
    let lines_to_show = args.tail.unwrap_or(50);

    if !log_path.exists() {
        let store = FragmentStore::new();
        if let Some(meta) = store.load(&args.name)? {
            if !session_is_alive(&meta) {
                anyhow::bail!(
                    "Session '{}' is not running (state: {}) and has no saved log file",
                    args.name,
                    meta.state
                );
            }
            if args.follow {
                println!(
                    "{} Following live session logs for '{}' (Ctrl+C to exit)",
                    "→".yellow(),
                    args.name.cyan().bold()
                );
                println!("{}", "─".repeat(80).dimmed());
            } else {
                println!("Logs for session '{}'", args.name.cyan().bold());
                println!("{}", "─".repeat(80).dimmed());
            }
            let socket = meta.socket.clone();
            let name = args.name.clone();
            let follow = args.follow;
            return tokio::task::spawn_blocking(move || {
                crate::commands::services::fetch_daemon_session_logs(
                    &socket,
                    &name,
                    lines_to_show,
                    follow,
                    "",
                )
            })
            .await
            .context("session log task panicked")?;
        }

        anyhow::bail!(
            "No logs found for fragment or session '{}'\n  Logs may not be enabled for this fragment",
            args.name
        );
    }

    if args.follow {
        println!(
            "{} Following logs for '{}' (Ctrl+C to exit)",
            "→".yellow(),
            args.name.cyan().bold()
        );
        println!("{}", "─".repeat(80).dimmed());

        let start_offset = std::fs::metadata(&log_path).map(|m| m.len()).unwrap_or(0);
        let lines = tail_file(log_path.clone(), lines_to_show).context("Failed to read logs")?;

        for line in lines {
            if args.timestamps {
                println!("{}", line);
            } else {
                println!("{}", strip_timestamp(&line));
            }
        }

        let mut stream = follow_file_from(log_path, start_offset)
            .await
            .context("Failed to follow logs")?;
        while let Some(line_result) = stream.next().await {
            let line = line_result.context("Failed to read line")?;
            if args.timestamps {
                println!("{}", line);
            } else {
                println!("{}", strip_timestamp(&line));
            }
        }
    } else {
        let lines = tail_file(log_path, lines_to_show).context("Failed to read logs")?;

        println!("Logs for fragment '{}'", args.name.cyan().bold());
        println!("{}", "─".repeat(80).dimmed());

        for line in &lines {
            if args.timestamps {
                println!("{}", line);
            } else {
                println!("{}", strip_timestamp(line));
            }
        }

        println!("{}", "─".repeat(80).dimmed());
        println!("{} Showing {} lines", "Info:".dimmed(), lines.len());
    }

    Ok(())
}
