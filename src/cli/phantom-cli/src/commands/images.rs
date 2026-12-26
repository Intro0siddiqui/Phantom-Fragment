use anyhow::{Context, Result};
use colored::*;
use std::fs;
use std::path::{Component, Path, PathBuf};

#[derive(clap::Args, Debug, Clone)]
pub struct ImagesArgs {
    /// Show recommended base images (distros + distroless)
    #[arg(short, long)]
    pub list: bool,

    /// Show layer sharing statistics
    #[arg(long)]
    pub stats: bool,

    /// Remove a specific cached local image
    #[arg(long, value_name = "IMAGE", conflicts_with_all = ["list", "stats", "prune"])]
    pub remove: Option<String>,

    /// Remove all cached local images
    #[arg(long, conflicts_with_all = ["list", "stats", "remove"])]
    pub prune: bool,
}

use crate::commands::CommandContext;

/// Validate an image reference and convert it to a safe single-component directory name.
///
/// Rejects empty strings, NUL bytes, leading slashes, backslashes, `.`/`..` segments,
/// and empty path segments so that callers cannot escape the images cache directory.
pub(crate) fn validate_image_name(image: &str) -> Result<String> {
    if image.is_empty() {
        anyhow::bail!("Invalid image name: must not be empty");
    }
    if image.contains('\0') {
        anyhow::bail!("Invalid image name {:?}: must not contain NUL bytes", image);
    }
    if image.starts_with('/') || image.starts_with('\\') {
        anyhow::bail!(
            "Invalid image name {:?}: must not be an absolute path",
            image
        );
    }
    if image.contains('\\') {
        anyhow::bail!(
            "Invalid image name {:?}: must not contain backslashes",
            image
        );
    }
    if !image
        .split('/')
        .all(|seg| !seg.is_empty() && seg != "." && seg != "..")
    {
        anyhow::bail!(
            "Invalid image name {:?}: must not contain empty, '.', or '..' path segments",
            image
        );
    }

    let simple_name = image.replace(':', "-").replace('/', "_");
    let mut components = Path::new(&simple_name).components();
    let is_single_normal = matches!(components.next(), Some(Component::Normal(_)))
        && components.next().is_none()
        && simple_name != "."
        && simple_name != "..";

    if !is_single_normal {
        anyhow::bail!(
            "Invalid image name {:?}: normalized path is not a single directory component",
            image
        );
    }

    Ok(simple_name)
}

/// Resolve the default cached images directory used by `ImagePuller`.
fn default_images_dir(ctx: &CommandContext) -> PathBuf {
    if nix::unistd::Uid::effective().is_root() {
        PathBuf::from("/var/lib/phantom/rootfs")
    } else {
        ctx.paths.rootfs()
    }
}

/// Compute total size of a path in bytes without following symlinks.
fn dir_size(path: &Path) -> u64 {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(_) => return 0,
    };
    if meta.file_type().is_symlink() {
        return 0;
    }
    if meta.is_file() {
        return meta.len();
    }
    if !meta.is_dir() {
        return 0;
    }

    let mut total = 0u64;
    let entries = match fs::read_dir(path) {
        Ok(e) => e,
        Err(_) => return 0,
    };
    for entry in entries.flatten() {
        total = total.saturating_add(dir_size(&entry.path()));
    }
    total
}

/// Format bytes as a human-readable size string.
fn format_bytes(bytes: u64) -> String {
    const KB: u64 = 1024;
    const MB: u64 = 1024 * 1024;
    const GB: u64 = 1024 * 1024 * 1024;

    if bytes >= GB {
        format!("{:.2} GB", bytes as f64 / GB as f64)
    } else if bytes >= MB {
        format!("{:.2} MB", bytes as f64 / MB as f64)
    } else if bytes >= KB {
        format!("{:.2} KB", bytes as f64 / KB as f64)
    } else {
        format!("{} B", bytes)
    }
}

/// Verify that `candidate` is not a symlink, that none of its intermediate components
/// beneath `base_dir` are symlinks, and that its canonical path stays strictly inside `base_dir`.
fn ensure_safe_child_path(base_dir: &Path, canon_base: &Path, candidate: &Path) -> Result<()> {
    let rel = candidate.strip_prefix(base_dir).with_context(|| {
        format!(
            "Refusing to access path outside images directory: {}",
            candidate.display()
        )
    })?;

    let mut cur = base_dir.to_path_buf();
    for component in rel.components() {
        match component {
            Component::Normal(part) => cur.push(part),
            _ => anyhow::bail!(
                "Refusing to access non-normal path component in '{}'",
                candidate.display()
            ),
        }
        let meta = fs::symlink_metadata(&cur)
            .with_context(|| format!("Failed to inspect '{}'", cur.display()))?;
        if meta.file_type().is_symlink() {
            anyhow::bail!(
                "Refusing to remove symlink '{}' in images directory",
                cur.display()
            );
        }
    }

    let canon_candidate = candidate
        .canonicalize()
        .with_context(|| format!("Failed to canonicalize '{}'", candidate.display()))?;
    if !canon_candidate.starts_with(canon_base) || canon_candidate == canon_base {
        anyhow::bail!(
            "Refusing to remove path '{}' escaping images directory '{}'",
            canon_candidate.display(),
            canon_base.display()
        );
    }

    Ok(())
}

/// Safely remove a specific cached local image inside `base_dir`.
///
/// Returns the number of freed bytes.
pub(crate) fn remove_cached_image(base_dir: &Path, image_name: &str) -> Result<u64> {
    let simple_name = validate_image_name(image_name)?;

    if !base_dir.exists() {
        anyhow::bail!("Image '{}' not found", image_name);
    }
    let base_meta = fs::symlink_metadata(base_dir).with_context(|| {
        format!(
            "Failed to inspect images directory '{}'",
            base_dir.display()
        )
    })?;
    if base_meta.file_type().is_symlink() {
        anyhow::bail!(
            "Refusing to modify symlinked images directory '{}'",
            base_dir.display()
        );
    }
    let canon_base = base_dir.canonicalize().with_context(|| {
        format!(
            "Failed to canonicalize images directory '{}'",
            base_dir.display()
        )
    })?;

    let normalized_candidate = base_dir.join(&simple_name);
    let target = if fs::symlink_metadata(&normalized_candidate).is_ok() {
        normalized_candidate
    } else if image_name != simple_name {
        let direct_candidate = base_dir.join(image_name);
        if fs::symlink_metadata(&direct_candidate).is_ok() {
            direct_candidate
        } else {
            anyhow::bail!("Image '{}' not found", image_name);
        }
    } else {
        anyhow::bail!("Image '{}' not found", image_name);
    };

    ensure_safe_child_path(base_dir, &canon_base, &target)?;

    let freed = dir_size(&target);
    let meta = fs::symlink_metadata(&target)?;
    if meta.is_dir() {
        fs::remove_dir_all(&target)
            .with_context(|| format!("Failed to remove image '{}'", target.display()))?;
    } else {
        fs::remove_file(&target)
            .with_context(|| format!("Failed to remove image '{}'", target.display()))?;
    }

    Ok(freed)
}

/// Safely remove all cached local images inside `base_dir`.
///
/// Fails closed if `base_dir` is a symlink or contains any symlink entry before deleting anything.
/// Returns `(removed_count, freed_bytes)`.
pub(crate) fn prune_cached_images(base_dir: &Path) -> Result<(usize, u64)> {
    if !base_dir.exists() {
        return Ok((0, 0));
    }

    let base_meta = fs::symlink_metadata(base_dir).with_context(|| {
        format!(
            "Failed to inspect images directory '{}'",
            base_dir.display()
        )
    })?;
    if base_meta.file_type().is_symlink() {
        anyhow::bail!(
            "Refusing to prune symlinked images directory '{}'",
            base_dir.display()
        );
    }
    let canon_base = base_dir.canonicalize().with_context(|| {
        format!(
            "Failed to canonicalize images directory '{}'",
            base_dir.display()
        )
    })?;

    // First pass: validate every entry before deleting anything.
    let mut targets = Vec::new();
    for entry in fs::read_dir(base_dir)
        .with_context(|| format!("Failed to read images directory '{}'", base_dir.display()))?
    {
        let entry = entry?;
        let path = entry.path();
        if path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|name| name.starts_with("temp-"))
        {
            continue;
        }
        ensure_safe_child_path(base_dir, &canon_base, &path)?;
        let meta = fs::symlink_metadata(&path)?;
        if meta.is_dir() {
            targets.push(path);
        }
    }

    let mut removed_count = 0usize;
    let mut freed_bytes = 0u64;
    for path in targets {
        let size = dir_size(&path);
        fs::remove_dir_all(&path).with_context(|| {
            format!(
                "Failed to remove cached image '{}' ({} image(s) already removed)",
                path.display(),
                removed_count
            )
        })?;
        removed_count += 1;
        freed_bytes = freed_bytes.saturating_add(size);
    }

    Ok((removed_count, freed_bytes))
}

/// Resolve the default cached images directory without requiring a `CommandContext`.
fn resolve_default_images_dir() -> PathBuf {
    if nix::unistd::Uid::effective().is_root() {
        PathBuf::from("/var/lib/phantom/rootfs")
    } else {
        crate::config::PhantomPaths::new().rootfs()
    }
}

/// Safely export a cached local image inside `base_dir` to an OCI archive tarball.
pub(crate) fn save_cached_image(
    base_dir: &Path,
    image: &str,
    output: &Path,
) -> Result<image_puller::SaveReport> {
    let simple_name = validate_image_name(image)?;

    if !base_dir.exists() {
        anyhow::bail!("Image '{}' not found", image);
    }
    let base_meta = fs::symlink_metadata(base_dir).with_context(|| {
        format!(
            "Failed to inspect images directory '{}'",
            base_dir.display()
        )
    })?;
    if base_meta.file_type().is_symlink() {
        anyhow::bail!(
            "Refusing to read symlinked images directory '{}'",
            base_dir.display()
        );
    }
    let canon_base = base_dir.canonicalize().with_context(|| {
        format!(
            "Failed to canonicalize images directory '{}'",
            base_dir.display()
        )
    })?;

    let normalized_candidate = base_dir.join(&simple_name);
    let target = if fs::symlink_metadata(&normalized_candidate).is_ok() {
        normalized_candidate
    } else if image != simple_name {
        let direct_candidate = base_dir.join(image);
        if fs::symlink_metadata(&direct_candidate).is_ok() {
            direct_candidate
        } else {
            anyhow::bail!("Image '{}' not found", image);
        }
    } else {
        anyhow::bail!("Image '{}' not found", image);
    };

    ensure_safe_child_path(base_dir, &canon_base, &target)?;

    let meta = fs::symlink_metadata(&target)
        .with_context(|| format!("Failed to inspect image '{}'", target.display()))?;
    if !meta.is_dir() {
        anyhow::bail!("Image path '{}' is not a directory", target.display());
    }

    image_puller::save_image_tar(&target, image, output)
}

/// Safely import an OCI archive tarball into `images_root`.
pub(crate) fn load_cached_image(
    images_root: &Path,
    input: &Path,
    tag: Option<&str>,
) -> Result<image_puller::LoadReport> {
    if let Some(t) = tag {
        validate_image_name(t)?;
    }

    if images_root.exists() {
        let base_meta = fs::symlink_metadata(images_root).with_context(|| {
            format!(
                "Failed to inspect images directory '{}'",
                images_root.display()
            )
        })?;
        if base_meta.file_type().is_symlink() {
            anyhow::bail!(
                "Refusing to load into symlinked images directory '{}'",
                images_root.display()
            );
        }
    }

    image_puller::load_image_tar(input, images_root, tag)
}

/// Export a cached local image to an OCI Image Layout tarball (`.tar` or `.tar.gz`).
pub fn save(image: &str, output: &Path) -> Result<()> {
    let images_dir = resolve_default_images_dir();
    let report = save_cached_image(&images_dir, image, output)?;
    println!(
        "{} Saved image '{}' to {}",
        "✓".green(),
        report.image_ref.cyan(),
        report.output_path.display()
    );
    println!(
        "  Size:   {} ({} bytes)",
        format_bytes(report.bytes_written),
        report.bytes_written
    );
    println!("  Digest: {}", report.layer_digest);
    Ok(())
}

/// Import an OCI Image Layout tarball (`.tar` or `.tar.gz`) into the local image cache.
pub fn load(input: &Path, tag: Option<&str>) -> Result<()> {
    let images_dir = resolve_default_images_dir();
    let report = load_cached_image(&images_dir, input, tag)?;
    println!("{} Loaded image '{}'", "✓".green(), report.image_ref.cyan());
    println!("  Layers: {}", report.layer_count);
    println!("  Rootfs: {}", report.rootfs_path.display());
    Ok(())
}

pub fn exec(ctx: CommandContext, args: ImagesArgs) -> Result<()> {
    use image_puller::ImagePuller;

    if let Some(ref image) = args.remove {
        let images_dir = default_images_dir(&ctx);
        let freed = remove_cached_image(&images_dir, image)?;
        println!(
            "{} Removed image '{}' ({} freed)",
            "✓".green(),
            image.cyan(),
            format_bytes(freed)
        );
        return Ok(());
    }

    if args.prune {
        let images_dir = default_images_dir(&ctx);
        let (count, freed) = prune_cached_images(&images_dir)?;
        if count == 0 {
            println!("No cached images to prune.");
        } else {
            println!(
                "{} Pruned {} cached image(s) ({} freed)",
                "✓".green(),
                count,
                format_bytes(freed)
            );
        }
        return Ok(());
    }

    if args.list {
        println!("{}", "Recommended Base Images".cyan().bold());
        println!(
            "{}",
            "────────────────────────────────────────────────────────────────────────────────"
                .dimmed()
        );
        println!("{}", "Popular Linux Distributions:".yellow());
        println!(
            "  {:<30} Minimal Linux (5MB) - Recommended for most uses",
            "alpine".cyan()
        );
        println!(
            "  {:<30} Ubuntu LTS (77MB) - Full-featured",
            "ubuntu:22.04".cyan()
        );
        println!(
            "  {:<30} Debian Stable (80MB)",
            "debian:bookworm-slim".cyan()
        );
        println!(
            "  {:<30} Fedora (190MB) - Cutting-edge packages",
            "fedora:latest".cyan()
        );
        println!(
            "  {:<30} Arch Linux (~400MB) - Rolling release",
            "archlinux:base".cyan()
        );
        println!(
            "  {:<30} Kali Linux (~125MB) - Security distro",
            "kalilinux/kali-rolling".cyan()
        );
        println!();
        println!("{}", "Google Distroless (Minimal, No Shell):".yellow());
        println!(
            "  {:<45} ~2MB - Static binaries",
            "gcr.io/distroless/static-debian12".cyan()
        );
        println!(
            "  {:<45} ~20MB - Dynamic binaries",
            "gcr.io/distroless/base-debian12".cyan()
        );
        println!(
            "  {:<45} ~50MB - Python apps",
            "gcr.io/distroless/python3-debian12".cyan()
        );
        println!(
            "  {:<45} ~100MB - Node.js apps",
            "gcr.io/distroless/nodejs18-debian12".cyan()
        );
        println!();
        println!("{}", "Usage:".dimmed());
        println!("  phantom run {} echo Hello", "alpine".green());
        println!(
            "  phantom run {} python3 -c 'print(1)'",
            "gcr.io/distroless/python3-debian12".green()
        );
    } else if args.stats {
        // Show layer sharing statistics
        use image_store_rs::{ImageStore, StorageConfig};

        let cache_base = if nix::unistd::Uid::effective().is_root() {
            PathBuf::from("/var/lib/phantom/cache")
        } else {
            let home = std::env::var("HOME")
                .or_else(|_| std::env::var("USERPROFILE"))
                .unwrap_or_else(|_| ".".to_string());
            PathBuf::from(&home).join(".phantom").join("cache")
        };

        let config = StorageConfig {
            base_path: cache_base,
            ..Default::default()
        };

        match ImageStore::new(config) {
            Ok(store) => {
                let stats = store.layer_stats();
                println!("{}", "Layer Sharing Statistics".cyan().bold());
                println!(
                    "{}",
                    "────────────────────────────────────────────────────────────────────────────────"
                        .dimmed()
                );
                println!("  Total unique layers: {}", stats.total_layers);
                println!("  Shared layers: {}", stats.shared_layers);
                println!("  Total layer references: {}", stats.total_refs);

                if stats.shared_layers > 0 {
                    println!(
                        "\n  {} Storage optimization active: {} layers are shared across images",
                        "✓".green(),
                        stats.shared_layers
                    );
                }
            }
            Err(e) => {
                println!("{} Could not load image store: {}", "Warning:".yellow(), e);
            }
        }
    } else {
        let puller = ImagePuller::new()?;
        let images = puller.list_available()?;

        println!("Fragment Image Registry");
        println!(
            "{}",
            "────────────────────────────────────────────────────────────────────────────────"
                .dimmed()
        );

        if images.is_empty() {
            println!("No images found");
            println!("\nUse 'phantom images --list' to see recommended base images.");
        } else {
            for image in images {
                println!("  - {}", image.cyan());
            }
            println!("\nUse 'phantom images --remove <IMAGE>' to remove an image.");
            println!("Use 'phantom images --prune' to remove all cached images.");
            println!("Use 'phantom images --list' to see recommended base images.");
            println!("Use 'phantom images --stats' to see layer sharing statistics.");
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use tempfile::TempDir;

    #[test]
    fn validate_image_name_rejects_traversal_and_invalid_inputs() {
        for bad in [
            "",
            "bad\0name",
            "..",
            ".",
            "../alpine",
            "alpine/../ubuntu",
            "/etc/passwd",
            "/alpine",
            "foo//bar",
            "foo/",
            "./alpine",
            "foo\\bar",
        ] {
            assert!(
                validate_image_name(bad).is_err(),
                "expected {:?} to be rejected",
                bad
            );
        }
    }

    #[test]
    fn validate_image_name_accepts_valid_refs() {
        assert_eq!(validate_image_name("alpine").unwrap(), "alpine");
        assert_eq!(validate_image_name("ubuntu:22.04").unwrap(), "ubuntu-22.04");
        assert_eq!(
            validate_image_name("gcr.io/distroless/static-debian12").unwrap(),
            "gcr.io_distroless_static-debian12"
        );
    }

    #[test]
    fn remove_cached_image_removes_valid_image_and_reports_bytes() {
        let tmp = TempDir::new().unwrap();
        let img_dir = tmp.path().join("ubuntu-22.04");
        fs::create_dir_all(&img_dir).unwrap();
        fs::write(img_dir.join("rootfs.bin"), vec![0u8; 2048]).unwrap();

        let freed = remove_cached_image(tmp.path(), "ubuntu:22.04").unwrap();
        assert_eq!(freed, 2048);
        assert!(!img_dir.exists());
    }

    #[test]
    fn remove_cached_image_rejects_symlink_escape() {
        let cache_dir = TempDir::new().unwrap();
        let outside_dir = TempDir::new().unwrap();
        let victim = outside_dir.path().join("victim.txt");
        fs::write(&victim, b"keep-me").unwrap();

        let link = cache_dir.path().join("evil");
        symlink(outside_dir.path(), &link).unwrap();

        assert!(remove_cached_image(cache_dir.path(), "evil").is_err());
        assert!(victim.exists(), "symlink target must not be deleted");
    }

    #[test]
    fn remove_cached_image_rejects_traversal_path() {
        let cache_dir = TempDir::new().unwrap();
        let res = remove_cached_image(cache_dir.path(), "../outside");
        assert!(res.is_err());
    }

    #[test]
    fn prune_cached_images_removes_all_and_reports_counts_and_bytes() {
        let tmp = TempDir::new().unwrap();
        let a = tmp.path().join("alpine");
        let b = tmp.path().join("debian-bookworm");
        fs::create_dir_all(&a).unwrap();
        fs::create_dir_all(&b).unwrap();
        fs::write(a.join("file1"), vec![1u8; 100]).unwrap();
        fs::write(b.join("file2"), vec![2u8; 250]).unwrap();

        let (count, freed) = prune_cached_images(tmp.path()).unwrap();
        assert_eq!(count, 2);
        assert_eq!(freed, 350);
        assert!(!a.exists());
        assert!(!b.exists());
    }

    #[test]
    fn prune_cached_images_fails_closed_on_symlink() {
        let cache_dir = TempDir::new().unwrap();
        let outside_dir = TempDir::new().unwrap();
        let victim = outside_dir.path().join("victim.txt");
        fs::write(&victim, b"keep-me").unwrap();

        let safe_img = cache_dir.path().join("alpine");
        fs::create_dir_all(&safe_img).unwrap();
        fs::write(safe_img.join("data"), b"abc").unwrap();

        let link = cache_dir.path().join("escape");
        symlink(outside_dir.path(), &link).unwrap();

        assert!(prune_cached_images(cache_dir.path()).is_err());
        assert!(victim.exists(), "symlink target must not be deleted");
        assert!(
            safe_img.exists(),
            "prune must fail closed before deleting entries"
        );
    }

    #[test]
    fn save_and_load_cached_image_roundtrip() {
        let src_cache = TempDir::new().unwrap();
        let dst_cache = TempDir::new().unwrap();
        let out_dir = TempDir::new().unwrap();

        let img_dir = src_cache.path().join("myorg_app-v1");
        fs::create_dir_all(img_dir.join("etc")).unwrap();
        fs::write(img_dir.join("etc/hello.txt"), b"hello oci").unwrap();

        let archive_path = out_dir.path().join("app.tar.gz");
        let save_report =
            save_cached_image(src_cache.path(), "myorg/app:v1", &archive_path).unwrap();
        assert_eq!(save_report.image_ref, "myorg/app:v1");
        assert!(save_report.bytes_written > 0);
        assert!(save_report.layer_digest.starts_with("sha256:"));
        assert!(archive_path.is_file());

        let load_report =
            load_cached_image(dst_cache.path(), &archive_path, Some("retagged:v2")).unwrap();
        assert_eq!(load_report.image_ref, "retagged:v2");
        assert_eq!(load_report.layer_count, 1);
        assert_eq!(
            fs::read(load_report.rootfs_path.join("etc/hello.txt")).unwrap(),
            b"hello oci"
        );
    }

    #[test]
    fn save_cached_image_rejects_traversal_and_symlink() {
        let cache_dir = TempDir::new().unwrap();
        let outside_dir = TempDir::new().unwrap();
        let out_dir = TempDir::new().unwrap();
        let archive_path = out_dir.path().join("out.tar");

        assert!(save_cached_image(cache_dir.path(), "../outside", &archive_path).is_err());

        fs::write(outside_dir.path().join("secret"), b"nope").unwrap();
        let link = cache_dir.path().join("evil");
        symlink(outside_dir.path(), &link).unwrap();
        assert!(save_cached_image(cache_dir.path(), "evil", &archive_path).is_err());
        assert!(!archive_path.exists());
    }

    #[test]
    fn load_cached_image_rejects_traversal_tag_and_symlink_root() {
        let src_cache = TempDir::new().unwrap();
        let out_dir = TempDir::new().unwrap();
        let img_dir = src_cache.path().join("alpine");
        fs::create_dir_all(&img_dir).unwrap();
        fs::write(img_dir.join("data"), b"ok").unwrap();

        let archive_path = out_dir.path().join("alpine.tar");
        save_cached_image(src_cache.path(), "alpine", &archive_path).unwrap();

        let dst_cache = TempDir::new().unwrap();
        assert!(load_cached_image(dst_cache.path(), &archive_path, Some("../evil")).is_err());

        let real_dst = TempDir::new().unwrap();
        let symlink_root = out_dir.path().join("symlink-root");
        symlink(real_dst.path(), &symlink_root).unwrap();
        assert!(load_cached_image(&symlink_root, &archive_path, None).is_err());
    }
}
