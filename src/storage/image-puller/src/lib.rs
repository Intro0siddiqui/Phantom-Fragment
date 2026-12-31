//! Image Puller - Download and extract OCI images to rootfs
//!
//! This module handles:
//! - Pulling OCI images from registries
//! - Extracting layers to rootfs directory
//! - Caching extracted rootfs for reuse
//! - Content-addressable storage via image-store-rs
//! - SHA256 verification of downloaded layers

pub mod image_config;
pub mod oci_archive;
pub mod user_resolve;
pub use image_config::OciImageConfig;
pub use oci_archive::{LoadReport, SaveReport, load_image_tar, save_image_tar};
pub use user_resolve::resolve_uid_gid;

use anyhow::{Context, Result};
use flate2::read::GzDecoder;
use image_store_rs::{ImageStore, StorageConfig};
use oci_registry_rs::RegistryClient;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::BufReader;
use std::path::{Path, PathBuf};
use tar::Archive;

/// Layer information with expected digest for verification
#[derive(Debug, Clone)]
pub struct LayerInfo {
    pub digest: String,
    pub size: u64,
    pub media_type: String,
}

/// Convert an image reference into a safe, single-component directory name.
///
/// Rejects empty components, `.`/`..` components and absolute paths so that a
/// reference like `../../etc` cannot be used to read or delete host paths.
fn image_dir_name(image_ref: &str) -> Result<String> {
    let valid_segments = !image_ref.is_empty()
        && !image_ref.contains('\0')
        && image_ref
            .split('/')
            .all(|segment| !segment.is_empty() && segment != "." && segment != "..");

    let simple_name = image_ref.replace(':', "-").replace('/', "_");
    let is_single_component = matches!(
        Path::new(&simple_name).components().next(),
        Some(std::path::Component::Normal(_))
    ) && Path::new(&simple_name).components().count() == 1;

    if !valid_segments || !is_single_component {
        anyhow::bail!("Invalid image reference: {:?}", image_ref);
    }

    Ok(simple_name)
}

/// Validate a layer digest and return the hex portion used as a cache file name.
///
/// Manifests are remote input, so a digest like `../../etc/cron.d/x` must never
/// be joined onto the cache directory.
fn digest_hex(digest: &str) -> Result<&str> {
    let hex = digest.strip_prefix("sha256:").unwrap_or(digest);
    if hex.is_empty() || hex.len() > 128 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        anyhow::bail!("Invalid layer digest: {:?}", digest);
    }
    Ok(hex)
}

/// Shorten a digest for logging without risking a non-char-boundary panic.
fn short_digest(digest: &str) -> String {
    digest.chars().take(12).collect()
}

/// Completion stamp written into a cached rootfs before it is published.
///
/// Extraction happens in a `temp-<image>` directory and is renamed into place
/// only after every layer succeeded; the stamp is written into the temp dir
/// *before* that rename, so its presence proves the tree is complete and came
/// from the recorded manifest/layers. A present-but-invalid stamp (corrupt,
/// unsupported version, wrong image, no layers) means the cached tree cannot
/// be trusted and is discarded. A *missing* stamp means a pre-stamp cache
/// entry or a manually extracted rootfs (the documented fallback), which is
/// accepted as-is rather than deleted under the user.
const STAMP_FILE: &str = ".phantom-stamp";
const STAMP_VERSION: u32 = 1;

#[derive(Debug, Serialize, Deserialize)]
struct RootfsStamp {
    version: u32,
    image_ref: String,
    manifest_digest: String,
    layers: Vec<String>,
    created_unix: u64,
}

#[derive(Debug, PartialEq, Eq)]
enum CacheState {
    Valid,
    LegacyUnstamped,
    Invalid(String),
}

fn stamp_state(rootfs: &Path, simple_name: &str) -> CacheState {
    let stamp_path = rootfs.join(STAMP_FILE);
    let raw = match fs::read_to_string(&stamp_path) {
        Ok(raw) => raw,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return CacheState::LegacyUnstamped;
        }
        Err(e) => return CacheState::Invalid(format!("unreadable stamp: {e}")),
    };
    let stamp: RootfsStamp = match serde_json::from_str(&raw) {
        Ok(stamp) => stamp,
        Err(e) => return CacheState::Invalid(format!("corrupt stamp: {e}")),
    };
    if stamp.version != STAMP_VERSION {
        return CacheState::Invalid(format!("unsupported stamp version {}", stamp.version));
    }
    if stamp.layers.is_empty() {
        return CacheState::Invalid("stamp records no layers".to_string());
    }
    if stamp.manifest_digest.is_empty() {
        return CacheState::Invalid("stamp records no manifest digest".to_string());
    }
    match image_dir_name(&stamp.image_ref) {
        Ok(name) if name == simple_name => {}
        Ok(name) => {
            return CacheState::Invalid(format!(
                "stamp is for image '{name}', not '{simple_name}'"
            ));
        }
        Err(e) => return CacheState::Invalid(format!("stamp image ref invalid: {e}")),
    }
    for layer in &stamp.layers {
        if let Err(e) = digest_hex(layer) {
            return CacheState::Invalid(format!("stamp layer digest invalid: {e}"));
        }
    }
    CacheState::Valid
}

/// Write the completion stamp atomically (temp file + rename in the same dir).
fn write_stamp(
    rootfs: &Path,
    image_ref: &str,
    manifest_digest: &str,
    layers: &[String],
) -> Result<()> {
    let stamp = RootfsStamp {
        version: STAMP_VERSION,
        image_ref: image_ref.to_string(),
        manifest_digest: manifest_digest.to_string(),
        layers: layers.to_vec(),
        created_unix: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0),
    };
    let json = serde_json::to_string_pretty(&stamp).context("Failed to serialize rootfs stamp")?;
    let tmp_path = rootfs.join(format!(".phantom-stamp.tmp.{}", std::process::id()));
    fs::write(&tmp_path, json)
        .with_context(|| format!("Failed to write rootfs stamp in {}", rootfs.display()))?;
    fs::rename(&tmp_path, rootfs.join(STAMP_FILE)).context("Failed to publish rootfs stamp")?;
    Ok(())
}

/// Lexically normalize `target` relative to `base` (or `root` for absolute
/// container-internal targets) and reject any traversal above `root`.
fn normalize_within_root(root: &Path, base: &Path, target: &Path) -> Result<PathBuf> {
    let mut normalized = if target.is_absolute() {
        root.to_path_buf()
    } else {
        base.to_path_buf()
    };

    for comp in target.components() {
        match comp {
            std::path::Component::Prefix(_)
            | std::path::Component::RootDir
            | std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                if normalized == root {
                    anyhow::bail!(
                        "Tar path or link target '{}' escapes extraction root '{}'",
                        target.display(),
                        root.display()
                    );
                }
                normalized.pop();
            }
            std::path::Component::Normal(part) => normalized.push(part),
        }
    }

    Ok(normalized)
}

/// Apply an OCI whiteout marker entry (`.wh..wh..opq` or `.wh.<name>`) if the
/// entry basename is a whiteout marker.
///
/// Returns `Ok(true)` when the entry was handled as a whiteout and MUST NOT be
/// unpacked to disk, or `Ok(false)` for normal entries. All deletions are
/// strictly bounded within `canonical_dest`.
pub(crate) fn apply_whiteout_if_marker(
    canonical_dest: &Path,
    entry_path: &Path,
    resolved_entry: &Path,
) -> Result<bool> {
    let Some(file_name) = entry_path.file_name().and_then(|n| n.to_str()) else {
        return Ok(false);
    };

    if file_name == ".wh..wh..opq" {
        let target_dir = resolved_entry.parent().unwrap_or(canonical_dest);
        if !target_dir.starts_with(canonical_dest) {
            anyhow::bail!(
                "Opaque whiteout directory escapes extraction root: {}",
                entry_path.display()
            );
        }
        if target_dir.is_dir() {
            for child in fs::read_dir(target_dir).with_context(|| {
                format!(
                    "Failed to read directory for opaque whiteout: {}",
                    target_dir.display()
                )
            })? {
                let child = child.with_context(|| {
                    format!(
                        "Failed to iterate directory for opaque whiteout: {}",
                        target_dir.display()
                    )
                })?;
                let child_path = child.path();
                if !child_path.starts_with(canonical_dest) || child_path == canonical_dest {
                    anyhow::bail!(
                        "Opaque whiteout target escapes extraction root: {}",
                        child_path.display()
                    );
                }
                let meta = fs::symlink_metadata(&child_path).with_context(|| {
                    format!("Failed to stat whiteout target: {}", child_path.display())
                })?;
                if meta.file_type().is_dir() {
                    fs::remove_dir_all(&child_path).with_context(|| {
                        format!(
                            "Failed to remove directory for opaque whiteout: {}",
                            child_path.display()
                        )
                    })?;
                } else {
                    fs::remove_file(&child_path).with_context(|| {
                        format!(
                            "Failed to remove entry for opaque whiteout: {}",
                            child_path.display()
                        )
                    })?;
                }
            }
        }
        return Ok(true);
    }

    if let Some(target_name) = file_name.strip_prefix(".wh.") {
        if target_name.is_empty()
            || target_name == "."
            || target_name == ".."
            || target_name.contains('/')
            || target_name.contains('\0')
        {
            anyhow::bail!("Invalid whiteout entry name: {:?}", file_name);
        }
        let target_dir = resolved_entry.parent().unwrap_or(canonical_dest);
        let target_path = target_dir.join(target_name);
        if !target_path.starts_with(canonical_dest) || target_path == canonical_dest {
            anyhow::bail!(
                "Whiteout target escapes extraction root: {}",
                entry_path.display()
            );
        }
        match fs::symlink_metadata(&target_path) {
            Ok(meta) => {
                if meta.file_type().is_dir() {
                    fs::remove_dir_all(&target_path).with_context(|| {
                        format!(
                            "Failed to remove directory for whiteout: {}",
                            target_path.display()
                        )
                    })?;
                } else {
                    fs::remove_file(&target_path).with_context(|| {
                        format!(
                            "Failed to remove entry for whiteout: {}",
                            target_path.display()
                        )
                    })?;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(e).with_context(|| {
                    format!("Failed to stat whiteout target: {}", target_path.display())
                });
            }
        }
        return Ok(true);
    }

    Ok(false)
}

/// Pull configuration with verification options
#[derive(Debug, Clone, Default)]
pub struct PullConfig {
    /// Enable strict SHA256 verification
    pub verify: bool,
}

pub struct ImagePuller {
    rootfs_base: PathBuf,
    cache_base: PathBuf,
    cache_dir: PathBuf,
    config: PullConfig,
}

impl ImagePuller {
    /// Create a new ImagePuller with default configuration
    pub fn new() -> Result<Self> {
        Self::with_config(PullConfig::default())
    }

    /// Create a new ImagePuller with custom configuration
    pub fn with_config(config: PullConfig) -> Result<Self> {
        // Determine storage location (prefer user home for non-root)
        let rootfs_base = if nix::unistd::Uid::effective().is_root() {
            PathBuf::from("/var/lib/phantom/rootfs")
        } else {
            let home = std::env::var("HOME")
                .or_else(|_| std::env::var("USERPROFILE"))
                .context("Failed to determine home directory")?;
            PathBuf::from(home).join(".phantom").join("rootfs")
        };

        let cache_base = rootfs_base
            .parent()
            .ok_or_else(|| anyhow::anyhow!("Invalid rootfs base path"))?
            .join("cache");
        let blobs_dir = cache_base.join("blobs");

        // Create directories
        fs::create_dir_all(&rootfs_base).context("Failed to create rootfs directory")?;
        fs::create_dir_all(&blobs_dir).context("Failed to create cache directory")?;

        Ok(Self {
            rootfs_base,
            cache_base,
            cache_dir: blobs_dir,
            config,
        })
    }

    /// Pull and extract an OCI image with SHA256 verification
    pub async fn pull(&self, image_ref: &str) -> Result<PathBuf> {
        log::info!("Pulling image: {}", image_ref);

        // Check if already extracted
        let simple_name = image_dir_name(image_ref)?;
        let rootfs_path = self.rootfs_base.join(&simple_name);

        if rootfs_path.exists() && self.usable_cached_rootfs(&rootfs_path, &simple_name) {
            log::info!("Using cached rootfs: {}", rootfs_path.display());
            return Ok(rootfs_path);
        }

        // The registry client and the image store are built here, not in
        // `with_config`: a cached rootfs needs neither, and constructing the
        // HTTP stack and loading TLS roots cost ~23 ms on every cold run.
        let client = RegistryClient::new(self.cache_base.clone())
            .context("Failed to create registry client")?;
        let mut store = ImageStore::new(StorageConfig {
            base_path: self.cache_base.clone(),
            ..Default::default()
        })
        .context("Failed to create image store")?;

        log::info!("Downloading image manifest...");

        // Pull image using registry client
        let image_info = client
            .pull(image_ref)
            .await
            .context("Failed to pull image from registry")?;

        log::info!(
            "Downloaded {} layers, total size: {} bytes",
            image_info.layers.len(),
            image_info.size
        );

        // Create a unique temporary extraction directory so concurrent pulls of
        // the same image cannot clobber each other.
        let temp_dir = self
            .rootfs_base
            .join(format!("temp-{}-{}", simple_name, uuid::Uuid::new_v4()));
        fs::create_dir_all(&temp_dir).context("Failed to create temp directory")?;

        let pull_res = (|| -> Result<()> {
            // Track layer digests for storage
            let mut layer_digests = Vec::new();
            let mut reused_layers = 0;

            // Extract each layer with verification
            for (idx, layer) in image_info.layers.iter().enumerate() {
                log::info!(
                    "Processing layer {}/{}: {}",
                    idx + 1,
                    image_info.layers.len(),
                    layer.digest
                );

                // Download and verify layer
                let layer_data = self.download_and_verify_layer(layer)?;

                // Store layer via image-store-rs API (content-addressable, deduplicated)
                let stored_digest = {
                    let was_new = store.get_layer(&layer.digest).is_err();

                    // Store layer with reference counting
                    let digest = store.store_layer(&layer_data, image_ref)?;

                    if was_new {
                        log::info!("  Layer {} stored (new)", short_digest(&digest));
                    } else {
                        log::info!("  Layer {} reused (shared)", short_digest(&digest));
                        reused_layers += 1;
                    }

                    digest
                };
                layer_digests.push(stored_digest);

                // Extract layer to temp directory
                self.extract_layer_data(&layer_data, &temp_dir)
                    .context(format!("Failed to extract layer {}", layer.digest))?;
            }

            // Store image manifest via image-store-rs
            store.store_image(
                image_ref,
                layer_digests.clone(),
                image_info.size,
                image_info.digest.clone(),
            )?;

            // Show layer sharing stats
            if reused_layers > 0 {
                log::info!(
                    "Storage saved: {} layers reused (layer deduplication)",
                    reused_layers
                );
            }

            // Persist OCI image runtime config alongside the rootfs before the
            // atomic rename so callers see a complete image + config pair.
            if let Some(ref raw_config) = image_info.config {
                let oci_config = OciImageConfig::from(raw_config.clone());
                image_config::write_image_config(&temp_dir, &oci_config)?;
                log::info!("Saved image config: {}", image_config::IMAGE_CONFIG_FILE);
            }

            // Stamp before publishing: the rename then atomically exposes a
            // complete rootfs together with its provenance record.
            write_stamp(&temp_dir, image_ref, &image_info.digest, &layer_digests)?;

            // Move to final location
            fs::rename(&temp_dir, &rootfs_path).context("Failed to move extracted rootfs")?;
            Ok(())
        })();

        if let Err(err) = pull_res {
            let _ = fs::remove_dir_all(&temp_dir);
            return Err(err);
        }

        log::info!(
            "✓ Image extracted successfully to: {}",
            rootfs_path.display()
        );

        Ok(rootfs_path)
    }

    /// Read a cached layer and verify its SHA256 digest
    fn download_and_verify_layer(&self, layer: &oci_registry_rs::LayerInfo) -> Result<Vec<u8>> {
        log::info!("Downloading layer {}...", short_digest(&layer.digest));

        // Find the blob file in cache (registry client already downloaded it)
        let digest_without_prefix = digest_hex(&layer.digest)?;
        let blob_path = self
            .cache_dir
            .join(format!("{}.tar.gzip", digest_without_prefix));

        if !blob_path.exists() {
            anyhow::bail!("Layer blob not found: {}", blob_path.display());
        }

        // Read the layer data
        let data = fs::read(&blob_path)
            .context(format!("Failed to read layer: {}", blob_path.display()))?;

        // Verify SHA256 if verification is enabled
        if self.config.verify {
            let mut hasher = Sha256::new();
            hasher.update(&data);
            let actual_digest = format!("{:x}", hasher.finalize());

            let expected = digest_hex(&layer.digest)?;
            if !actual_digest.eq_ignore_ascii_case(expected) {
                anyhow::bail!(
                    "Layer digest mismatch: expected {}, got {}",
                    expected,
                    actual_digest
                );
            }
            log::info!("✓ Layer {} verified", short_digest(&layer.digest));
        }

        Ok(data)
    }

    /// Extract layer data to destination while rejecting escaping paths, symlinks, and hardlinks.
    fn extract_layer_data(&self, data: &[u8], dest: &Path) -> Result<()> {
        fs::create_dir_all(dest)
            .with_context(|| format!("Failed to create destination: {}", dest.display()))?;
        let canonical_dest = dest
            .canonicalize()
            .with_context(|| format!("Failed to canonicalize destination: {}", dest.display()))?;

        let buf_reader = BufReader::new(data);
        let decoder = GzDecoder::new(buf_reader);
        let mut archive = Archive::new(decoder);

        for entry in archive
            .entries()
            .context("Failed to read tar archive entries")?
        {
            let mut entry = entry.context("Failed to read tar entry")?;
            let entry_type = entry.header().entry_type();
            let entry_path = entry
                .path()
                .context("Invalid path in tar entry")?
                .into_owned();

            // Verify entry path stays within destination root.
            let resolved_entry =
                normalize_within_root(&canonical_dest, &canonical_dest, &entry_path)?;

            // Apply OCI whiteout markers (.wh..wh..opq / .wh.<name>) without unpacking them.
            if apply_whiteout_if_marker(&canonical_dest, &entry_path, &resolved_entry)? {
                continue;
            }

            // Verify symlink and hardlink targets stay within destination root.
            if (entry_type == tar::EntryType::Symlink || entry_type == tar::EntryType::Link)
                && let Some(link_target) = entry
                    .link_name()
                    .context("Invalid link target in tar entry")?
            {
                let base = if entry_type == tar::EntryType::Link {
                    canonical_dest.as_path()
                } else {
                    resolved_entry.parent().unwrap_or(&canonical_dest)
                };
                normalize_within_root(&canonical_dest, base, &link_target)?;
            }

            if !entry
                .unpack_in(&canonical_dest)
                .with_context(|| format!("Failed to unpack tar entry: {}", entry_path.display()))?
            {
                anyhow::bail!(
                    "Refusing to unpack unsafe tar entry: {}",
                    entry_path.display()
                );
            }
        }

        Ok(())
    }

    /// Whether an existing rootfs directory may be used as-is.
    ///
    /// Stamp-valid and legacy unstamped (pre-stamp cache or manually
    /// extracted) rootfs trees are accepted. A present-but-invalid stamp
    /// means the cached tree is corrupt or partly extracted: it is removed
    /// so the caller falls through to a fresh pull instead of silently
    /// running an untrusted filesystem. Validation is local only — one
    /// small file read and parse — so the cached path stays network-free.
    fn usable_cached_rootfs(&self, rootfs_path: &Path, simple_name: &str) -> bool {
        match stamp_state(rootfs_path, simple_name) {
            CacheState::Valid | CacheState::LegacyUnstamped => true,
            CacheState::Invalid(reason) => {
                log::warn!(
                    "Discarding cached rootfs {}: {}",
                    rootfs_path.display(),
                    reason
                );
                let _ = fs::remove_dir_all(rootfs_path);
                false
            }
        }
    }

    /// Get path to a rootfs for an image (manual or automatic)
    /// Synchronously resolve a usable cached rootfs directory for `image_ref`, if present.
    pub fn cached_rootfs_path(&self, image_ref: &str) -> Result<Option<PathBuf>> {
        let simple_name = image_dir_name(image_ref)?;
        let rootfs_path = self.rootfs_base.join(&simple_name);
        if rootfs_path.exists() && self.usable_cached_rootfs(&rootfs_path, &simple_name) {
            Ok(Some(rootfs_path))
        } else {
            Ok(None)
        }
    }

    pub async fn get_rootfs(&self, image_ref: &str, auto_pull: bool) -> Result<PathBuf> {
        let simple_name = image_dir_name(image_ref)?;
        let rootfs_path = self.rootfs_base.join(&simple_name);

        if rootfs_path.exists() && self.usable_cached_rootfs(&rootfs_path, &simple_name) {
            log::info!("Using cached rootfs: {}", rootfs_path.display());
            return Ok(rootfs_path);
        }

        if auto_pull {
            // Attempt automatic pull
            log::info!("Rootfs not found, attempting automatic pull...");
            return self.pull(image_ref).await;
        }

        // Not found and no auto-pull - provide helpful error
        anyhow::bail!(
            "Rootfs not found for image '{}'. Please:\n\
             1. Run with --pull flag to download automatically\n\
             2. Or manually extract to: {}\n\
             \n\
             Example manual extraction:\n\
             mkdir -p {}\n\
             docker export $(docker create {}) | tar -C {} -xf -",
            image_ref,
            rootfs_path.display(),
            rootfs_path.display(),
            image_ref,
            rootfs_path.display()
        );
    }

    /// Remove a specific rootfs image
    pub fn remove_image(&self, image_name: &str) -> Result<()> {
        // Validate before touching the filesystem: a name such as `../..`
        // must never resolve outside of the rootfs directory.
        let simple_name = image_dir_name(image_name)?;
        let rootfs_path = self.rootfs_base.join(&simple_name);

        if rootfs_path.exists() {
            fs::remove_dir_all(&rootfs_path)
                .with_context(|| format!("Failed to remove rootfs: {}", rootfs_path.display()))?;
            log::info!("Removed rootfs: {}", simple_name);
        } else {
            // Try direct match if simple name conversion didn't match
            let direct_path = self.rootfs_base.join(image_name);
            if direct_path.exists() {
                fs::remove_dir_all(&direct_path).with_context(|| {
                    format!("Failed to remove rootfs: {}", direct_path.display())
                })?;
                log::info!("Removed rootfs: {}", image_name);
            } else {
                anyhow::bail!("Image rootfs not found: {}", image_name);
            }
        }
        Ok(())
    }

    /// Remove all rootfs images
    pub fn remove_all_images(&self) -> Result<()> {
        if self.rootfs_base.exists() {
            for entry in fs::read_dir(&self.rootfs_base)? {
                let entry = entry?;
                let path = entry.path();
                if path.is_dir() {
                    fs::remove_dir_all(&path)
                        .with_context(|| format!("Failed to remove: {}", path.display()))?;
                }
            }
            log::info!("Removed all images");
        }
        Ok(())
    }

    /// List available rootfs directories
    pub fn list_available(&self) -> Result<Vec<String>> {
        let mut images = Vec::new();

        if self.rootfs_base.exists() {
            for entry in fs::read_dir(&self.rootfs_base)? {
                let entry = entry?;
                if entry.file_type()?.is_dir()
                    && let Some(name) = entry.file_name().to_str()
                    && !name.starts_with("temp-")
                {
                    images.push(name.to_string());
                }
            }
        }

        Ok(images)
    }

    /// Clear the layer cache directory
    /// Returns the number of files removed
    pub fn clear_cache(&self) -> Result<usize> {
        if !self.cache_dir.exists() {
            log::info!("Cache directory does not exist, nothing to clear");
            return Ok(0);
        }

        // Security check: refuse to delete symlinks
        if self.is_symlink(&self.cache_dir)? {
            anyhow::bail!(
                "Security error: refusing to delete symlink cache directory: {}. This could be a symlink attack.",
                self.cache_dir.display()
            );
        }

        let file_count = self.get_dir_file_count(&self.cache_dir)?;

        log::info!("Clearing cache directory: {}", self.cache_dir.display());

        // Remove all contents of the cache directory
        for entry in fs::read_dir(&self.cache_dir).context("Failed to read cache directory")? {
            let entry = entry.context("Failed to read cache entry")?;
            let path = entry.path();

            // Security check for each entry
            if self.is_symlink(&path)? {
                log::warn!("Skipping symlink (security): {}", path.display());
                continue;
            }

            if path.is_dir() {
                fs::remove_dir_all(&path).with_context(|| {
                    format!("Failed to remove cache directory: {}", path.display())
                })?;
            } else {
                fs::remove_file(&path)
                    .with_context(|| format!("Failed to remove cache file: {}", path.display()))?;
            }
        }

        log::info!("Cleared {} files from cache", file_count);
        Ok(file_count)
    }

    /// Get the total size of the cache directory in bytes
    pub fn get_cache_size(&self) -> Result<u64> {
        if !self.cache_dir.exists() {
            return Ok(0);
        }
        self.get_dir_size(&self.cache_dir)
    }

    /// Get the number of files in the cache directory
    pub fn get_cache_file_count(&self) -> Result<usize> {
        if !self.cache_dir.exists() {
            return Ok(0);
        }
        self.get_dir_file_count(&self.cache_dir)
    }

    /// Helper: Get total size of a directory in bytes (recursive)
    #[allow(clippy::only_used_in_recursion)]
    fn get_dir_size(&self, path: &Path) -> Result<u64> {
        let mut total_size = 0u64;

        for entry in fs::read_dir(path).context(format!("Failed to read directory: {:?}", path))? {
            let entry = entry.context("Failed to read directory entry")?;
            let metadata = entry.metadata().context("Failed to get entry metadata")?;

            if metadata.is_file() {
                total_size += metadata.len();
            } else if metadata.is_dir() {
                total_size += self.get_dir_size(&entry.path())?;
            }
        }

        Ok(total_size)
    }

    /// Helper: Count number of files in a directory (recursive)
    #[allow(clippy::only_used_in_recursion)]
    fn get_dir_file_count(&self, path: &Path) -> Result<usize> {
        let mut count = 0;

        for entry in fs::read_dir(path).context(format!("Failed to read directory: {:?}", path))? {
            let entry = entry.context("Failed to read directory entry")?;
            let metadata = entry.metadata().context("Failed to get entry metadata")?;

            if metadata.is_file() {
                count += 1;
            } else if metadata.is_dir() {
                count += self.get_dir_file_count(&entry.path())?;
            }
        }

        Ok(count)
    }

    /// Helper: Check if a path is a symlink (security check)
    fn is_symlink(&self, path: &Path) -> Result<bool> {
        match fs::symlink_metadata(path) {
            Ok(metadata) => Ok(metadata.file_type().is_symlink()),
            Err(_) => Ok(false),
        }
    }
}

impl Default for ImagePuller {
    fn default() -> Self {
        Self::new().expect("Failed to create ImagePuller")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_image_dir_name_is_safe() {
        assert_eq!(image_dir_name("alpine:3.18").unwrap(), "alpine-3.18");
        assert_eq!(
            image_dir_name("ghcr.io/user/app:v1").unwrap(),
            "ghcr.io_user_app-v1"
        );
        assert_eq!(image_dir_name("nginx").unwrap(), "nginx");
    }

    #[test]
    fn test_image_dir_name_rejects_traversal() {
        for name in [
            "..",
            ".",
            "../..",
            "../../etc",
            "/etc/passwd",
            "foo/../../bar",
            "",
            "a\0b",
        ] {
            assert!(
                image_dir_name(name).is_err(),
                "image reference {:?} should be rejected",
                name
            );
        }
    }

    #[test]
    fn test_digest_hex_rejects_traversal() {
        assert_eq!(digest_hex("sha256:abcdef0123").unwrap(), "abcdef0123");
        assert_eq!(digest_hex("abcdef0123").unwrap(), "abcdef0123");

        for digest in [
            "../../etc/passwd",
            "sha256:../x",
            "sha256:",
            "sha256:zzzz",
            "",
        ] {
            assert!(
                digest_hex(digest).is_err(),
                "digest {:?} should be rejected",
                digest
            );
        }
    }

    fn stamp_test_rootfs(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("phantom-stamp-test-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn test_stamp_roundtrip_validates() {
        let rootfs = stamp_test_rootfs("roundtrip");
        let layers = vec!["sha256:abcdef0123".to_string()];
        write_stamp(&rootfs, "alpine", "sha256:manifest", &layers).unwrap();
        assert_eq!(stamp_state(&rootfs, "alpine"), CacheState::Valid);
        let _ = fs::remove_dir_all(&rootfs);
    }

    #[test]
    fn test_missing_stamp_is_legacy_unstamped() {
        let rootfs = stamp_test_rootfs("unstamped");
        assert_eq!(stamp_state(&rootfs, "alpine"), CacheState::LegacyUnstamped);
        let _ = fs::remove_dir_all(&rootfs);
    }

    #[test]
    fn test_corrupt_stamp_is_invalid() {
        let rootfs = stamp_test_rootfs("corrupt");
        fs::write(rootfs.join(STAMP_FILE), "{not json").unwrap();
        assert!(matches!(
            stamp_state(&rootfs, "alpine"),
            CacheState::Invalid(_)
        ));
        let _ = fs::remove_dir_all(&rootfs);
    }

    #[test]
    fn test_stamp_for_other_image_is_invalid() {
        let rootfs = stamp_test_rootfs("wrongimage");
        let layers = vec!["sha256:abcdef0123".to_string()];
        write_stamp(&rootfs, "busybox", "sha256:manifest", &layers).unwrap();
        assert!(matches!(
            stamp_state(&rootfs, "alpine"),
            CacheState::Invalid(_)
        ));
        let _ = fs::remove_dir_all(&rootfs);
    }

    #[test]
    fn test_stamp_without_layers_is_invalid() {
        let rootfs = stamp_test_rootfs("nolayers");
        write_stamp(&rootfs, "alpine", "sha256:manifest", &[]).unwrap();
        assert!(matches!(
            stamp_state(&rootfs, "alpine"),
            CacheState::Invalid(_)
        ));
        let _ = fs::remove_dir_all(&rootfs);
    }

    #[test]
    fn test_short_digest_handles_multibyte() {
        // Must not panic on a non-char-boundary slice
        assert_eq!(short_digest("ééééééééééééééé"), "éééééééééééé");
        assert_eq!(short_digest("sha256:abc"), "sha256:abc");
    }

    #[test]
    fn test_apply_whiteout_file_and_dir() {
        let root = stamp_test_rootfs("wh-single");
        let canonical = root.canonicalize().unwrap();
        let etc = canonical.join("etc");
        fs::create_dir_all(&etc).unwrap();
        fs::write(etc.join("keep"), b"keep").unwrap();
        fs::write(etc.join("drop"), b"drop").unwrap();
        fs::create_dir_all(etc.join("olddir")).unwrap();
        fs::write(etc.join("olddir/inner"), b"x").unwrap();

        let wh_file = Path::new("etc/.wh.drop");
        assert!(apply_whiteout_if_marker(&canonical, wh_file, &etc.join(".wh.drop")).unwrap());
        assert!(!etc.join("drop").exists());
        assert!(etc.join("keep").exists());

        let wh_dir = Path::new("etc/.wh.olddir");
        assert!(apply_whiteout_if_marker(&canonical, wh_dir, &etc.join(".wh.olddir")).unwrap());
        assert!(!etc.join("olddir").exists());

        // Normal entry returns false and is untouched.
        let normal = Path::new("etc/keep");
        assert!(!apply_whiteout_if_marker(&canonical, normal, &etc.join("keep")).unwrap());
        assert!(etc.join("keep").exists());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_apply_whiteout_opaque() {
        let root = stamp_test_rootfs("wh-opq");
        let canonical = root.canonicalize().unwrap();
        let sub = canonical.join("var/cache");
        fs::create_dir_all(sub.join("nested")).unwrap();
        fs::write(sub.join("a"), b"a").unwrap();
        fs::write(sub.join("nested/b"), b"b").unwrap();
        fs::write(canonical.join("outside"), b"safe").unwrap();

        let opq = Path::new("var/cache/.wh..wh..opq");
        assert!(apply_whiteout_if_marker(&canonical, opq, &sub.join(".wh..wh..opq")).unwrap());
        assert!(sub.is_dir());
        assert!(!sub.join("a").exists());
        assert!(!sub.join("nested").exists());
        assert!(canonical.join("outside").exists());

        let _ = fs::remove_dir_all(&root);
    }
}
