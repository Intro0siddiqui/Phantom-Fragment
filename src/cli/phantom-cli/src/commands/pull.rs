use anyhow::{Context, Result};
use image_puller::{ImagePuller, PullConfig};

use crate::ui;

#[derive(clap::Args, Debug, Clone)]
pub struct PullArgs {
    /// Image reference to pull (e.g., alpine, ubuntu:22.04, ghcr.io/org/img:tag)
    pub image: String,

    /// Enable strict SHA256 verification of downloaded layers
    #[arg(long)]
    pub verify: bool,

    /// Re-pull even if a cached rootfs already exists
    #[arg(short = 'f', long)]
    pub force: bool,
}

pub async fn exec(args: PullArgs) -> Result<()> {
    let image_ref = args.image.trim();
    if image_ref.is_empty() {
        anyhow::bail!("Image reference must not be empty");
    }

    let puller = ImagePuller::with_config(PullConfig {
        verify: args.verify,
    })
    .context("Failed to create ImagePuller")?;

    if args.force
        && let Err(e) = puller.remove_image(image_ref)
        && !e.to_string().contains("Image rootfs not found")
    {
        return Err(e).with_context(|| {
            format!(
                "Failed to clear cached rootfs for '{}' before re-pull",
                image_ref
            )
        });
    }

    let rootfs_path = puller
        .pull(image_ref)
        .await
        .with_context(|| format!("Failed to pull image '{}'", image_ref))?;

    ui::success(&format!("Pulled '{}'", image_ref));
    ui::info("Rootfs:", &rootfs_path.display().to_string());
    Ok(())
}
