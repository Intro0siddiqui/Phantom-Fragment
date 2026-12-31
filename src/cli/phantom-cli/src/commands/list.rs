use crate::commands::CommandContext;
use crate::session::{SessionState, session_is_alive};
use crate::ui::{dimmed, print_divider_full, print_header};
use colored::*;

#[derive(clap::Args, Clone, Debug)]
pub struct ListArgs {
    /// Show all fragments (including stopped)
    #[arg(short, long)]
    pub all: bool,

    /// Validate all fragments and reap dead records
    #[arg(long)]
    pub validate: bool,
}

pub fn exec(ctx: CommandContext, args: ListArgs) -> anyhow::Result<()> {
    let CommandContext { store, .. } = ctx;
    print_header("Fragment Store");
    print_divider_full();

    if args.validate {
        let live = store.list()?;
        println!(
            "{} Validated {} live fragment(s)",
            "[VALIDATE]".blue().bold(),
            live.len()
        );
        println!();
    }

    let all_fragments = store.list_all()?;
    let fragments: Vec<_> = if args.all {
        all_fragments.clone()
    } else {
        all_fragments
            .iter()
            .filter(|f| session_is_alive(f))
            .cloned()
            .collect()
    };

    if fragments.is_empty() {
        dimmed("No fragments found");
        return Ok(());
    }

    println!(
        "{:<20} {:<10} {:<13} {:<16} {:<12} {:<8}",
        "NAME".bold(),
        "PID".bold(),
        "STATE".bold(),
        "IMAGE".bold(),
        "PROFILE".bold(),
        "ALIVE".bold()
    );
    print_divider_full();

    for fragment in &fragments {
        let alive = session_is_alive(fragment);
        let state_colored = match fragment.state {
            SessionState::Running => "running".green(),
            SessionState::Detached => "detached".green(),
            SessionState::Frozen => "frozen".cyan(),
            SessionState::Checkpointed => "checkpointed".blue(),
            SessionState::Dead => "stopped".yellow(),
        };

        let pid_str = if fragment.command_pid > 0 {
            fragment.command_pid.to_string()
        } else {
            "N/A".to_string()
        };
        let image_str = if fragment.image.is_empty() {
            "-"
        } else {
            fragment.image.as_str()
        };
        let profile_str = fragment.profile.as_deref().unwrap_or("sandbox");
        let alive_str = if alive {
            "yes".green()
        } else {
            "no".dimmed()
        };

        println!(
            "{:<20} {:<10} {:<13} {:<16} {:<12} {:<8}",
            fragment.name.cyan(),
            pid_str,
            state_colored,
            image_str,
            profile_str,
            alive_str
        );
    }

    println!();
    let total = all_fragments.len();
    let running = all_fragments.iter().filter(|f| session_is_alive(f)).count();

    println!(
        "{} {} total, {} running",
        "Summary:".dimmed(),
        total,
        running
    );

    Ok(())
}
