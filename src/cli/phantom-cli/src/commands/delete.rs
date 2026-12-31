use anyhow::{Context, Result};
use colored::Colorize;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use crate::commands::CommandContext;
use crate::session::{FragmentStore, SessionMeta, session_is_alive};
use crate::ui::{error_with_prefix, success, warn, warn_with_prefix};

#[derive(clap::Args, Clone, Debug)]
pub struct DeleteArgs {
    /// Fragment name to destroy
    pub name: String,
    /// Force destroy even if running
    #[arg(short, long)]
    pub force: bool,
    /// Also remove associated rootfs image
    #[arg(long)]
    pub remove_rootfs: bool,
    /// Skip confirmation prompts
    #[arg(short = 'y', long)]
    pub yes: bool,
}

/// Find the rootfs directory for a fragment
///
/// Searches in the standard rootfs location: ~/.phantom/rootfs/<fragment_name>
pub fn find_fragment_rootfs(name: &str, paths: &crate::config::PhantomPaths) -> Option<PathBuf> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.contains('\0')
        || name.contains("..")
    {
        return None;
    }
    let rootfs_path = paths.rootfs().join(name);
    if rootfs_path.exists() {
        Some(rootfs_path)
    } else {
        None
    }
}

/// Check if an image is used by other fragments
pub fn check_image_dependencies(image: &str, store: &FragmentStore) -> Result<Vec<String>> {
    let mut dependents = Vec::new();
    for fragment in store.list_all()? {
        if !fragment.image.is_empty() && fragment.image == image {
            dependents.push(fragment.name);
        }
    }
    Ok(dependents)
}

/// Check if a path is currently mounted by any process
pub fn is_path_mounted(path: &Path) -> Result<bool> {
    let proc_dir = Path::new("/proc");

    if !proc_dir.exists() {
        return Ok(false);
    }

    let target_path = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
    let target_str = target_path.to_string_lossy();

    for entry in fs::read_dir(proc_dir).context("Failed to read /proc directory")? {
        let entry = match entry {
            Ok(e) => e,
            Err(_) => continue,
        };

        let dir_name = entry.file_name();
        let dir_name_str = dir_name.to_string_lossy();

        if !dir_name_str.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }

        let mountinfo_path = entry.path().join("mountinfo");
        if !mountinfo_path.exists() {
            continue;
        }

        if let Ok(content) = fs::read_to_string(&mountinfo_path) {
            for line in content.lines() {
                let fields: Vec<&str> = line.split_whitespace().collect();
                if fields.len() >= 5 {
                    let mount_point = fields[4];
                    if mount_point == target_str.as_ref() {
                        return Ok(true);
                    }
                }
            }
        }
    }

    Ok(false)
}

/// Get list of running fragments that use a specific image
fn get_running_fragments_using_image(image: &str, store: &FragmentStore) -> Vec<SessionMeta> {
    store
        .list_all()
        .unwrap_or_default()
        .into_iter()
        .filter(|f| !f.image.is_empty() && f.image == image && session_is_alive(f))
        .collect()
}

/// Confirm deletion with user (unless --yes is specified)
fn confirm_deletion(message: &str, skip_confirm: bool) -> Result<bool> {
    if skip_confirm {
        return Ok(true);
    }

    print!("{} [y/N] ", message);
    io::stdout().flush()?;
    let mut input = String::new();
    io::stdin().read_line(&mut input)?;

    Ok(input.trim().eq_ignore_ascii_case("y"))
}

pub fn exec(ctx: CommandContext, args: DeleteArgs) -> anyhow::Result<()> {
    let CommandContext { paths, store, .. } = ctx;
    let DeleteArgs {
        name,
        force,
        remove_rootfs,
        yes,
    } = args;

    FragmentStore::validate_name(&name)?;
    println!("{} {}", "Destroying fragment:".red().bold(), name.cyan());

    let fragment = match store.load(&name)? {
        Some(f) => f,
        None => {
            error_with_prefix("Error:", &format!("Fragment '{}' not found", name));
            std::process::exit(1);
        }
    };

    let alive = session_is_alive(&fragment);
    if alive && !force {
        error_with_prefix(
            "Error:",
            "Fragment is running. Use --force to destroy anyway",
        );
        std::process::exit(1);
    }

    let rootfs_path = find_fragment_rootfs(&name, &paths);
    let mut should_remove_rootfs = remove_rootfs;

    if !fragment.image.is_empty() {
        let image_name = &fragment.image;
        let dependents = check_image_dependencies(image_name, store)?;
        let other_dependents: Vec<&String> = dependents.iter().filter(|d| *d != &name).collect();

        if !other_dependents.is_empty() {
            warn_with_prefix(
                "WARNING:",
                &format!(
                    "Image '{}' is used by other fragment(s): {}",
                    image_name,
                    other_dependents
                        .iter()
                        .map(|s| s.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
            );

            let running_dependents = get_running_fragments_using_image(image_name, store);
            if !running_dependents.is_empty() {
                warn_with_prefix(
                    "WARNING:",
                    &format!(
                        "The following running fragment(s) depend on this image: {}",
                        running_dependents
                            .iter()
                            .map(|f| f.name.as_str())
                            .collect::<Vec<_>>()
                            .join(", ")
                    ),
                );

                if !force && !yes {
                    let confirmed = confirm_deletion(
                        "Removing rootfs may affect running fragments. Continue anyway?",
                        yes,
                    )?;
                    if !confirmed {
                        println!("Aborted.");
                        return Ok(());
                    }
                }
            }

            if !remove_rootfs {
                println!(
                    "{} Image '{}' is shared. Use --remove-rootfs to also delete the rootfs",
                    "ℹ".blue(),
                    image_name
                );
                should_remove_rootfs = false;
            }
        }
    }

    if should_remove_rootfs
        && let Some(ref rootfs) = rootfs_path
        && is_path_mounted(rootfs)?
    {
        error_with_prefix(
            "Error:",
            &format!(
                "Cannot remove rootfs: '{}' is currently mounted",
                rootfs.display()
            ),
        );
        println!(
            "{} Use 'umount {}' to unmount before deletion",
            "ℹ".blue(),
            rootfs.display()
        );
        should_remove_rootfs = false;
    }

    if alive {
        let _ = store.update(&name, |m| {
            m.stop_requested = true;
        });
        println!("  {} Terminating PID {}", "→".yellow(), fragment.command_pid);
        if let Err(e) = crate::commands::stop::signal_fragment(&fragment, true) {
            warn(&format!("{}", e));
        }
    }

    if !fragment.image.is_empty() {
        let pool_path = crate::fragment_pool::pool_dir(&fragment.image);
        if let Ok(mut pool) = crate::fragment_pool::FragmentPool::load_from_path(&pool_path) {
            let _ = pool.release_session_pid(fragment.daemon_pid, &name);
        }
    }

    store.remove(&name)?;
    success("Removed from fragment store");

    crate::layer::remove(&crate::layer::session_layer_dir(&paths.layers(), &name));

    // Clean up any legacy storage state file
    let storage_dir = paths.storage();
    let state_path = storage_dir.join(format!("{}.json", name));
    if state_path.exists() {
        if let Err(e) = fs::remove_file(&state_path) {
            warn(&format!("Failed to delete from storage: {}", e));
        } else {
            success("Cleaned up legacy storage");
        }
    }

    if should_remove_rootfs {
        if let Some(rootfs) = rootfs_path {
            if !yes && !force {
                let confirmed = confirm_deletion(
                    &format!(
                        "Are you sure you want to delete rootfs at '{}'?",
                        rootfs.display()
                    ),
                    yes,
                )?;
                if !confirmed {
                    println!("{} Rootfs deletion skipped", "ℹ".blue());
                } else {
                    match fs::remove_dir_all(&rootfs) {
                        Ok(_) => success(&format!("Removed rootfs: {}", rootfs.display())),
                        Err(e) => warn(&format!("Failed to remove rootfs: {}", e)),
                    }
                }
            } else {
                match fs::remove_dir_all(&rootfs) {
                    Ok(_) => success(&format!("Removed rootfs: {}", rootfs.display())),
                    Err(e) => warn(&format!("Failed to remove rootfs: {}", e)),
                }
            }
        } else {
            warn("Rootfs not found, skipping removal");
        }
    }

    println!("{} Fragment destroyed", "✓".green().bold());

    Ok(())
}
