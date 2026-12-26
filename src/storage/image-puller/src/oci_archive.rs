#![deny(unsafe_code)]
//! OCI Image Layout tarball export (`save`) and import (`load`).
//!
//! Produces and consumes standard OCI Image Layout archives containing:
//! - `oci-layout` (`{"imageLayoutVersion":"1.0.0"}`)
//! - `index.json` (with `org.opencontainers.image.ref.name` annotation)
//! - `blobs/sha256/<manifest_digest>`
//! - `blobs/sha256/<config_digest>`
//! - `blobs/sha256/<layer_digest>` (gzipped tar of rootfs excluding `phantom-config.json`)

use crate::image_config::{self, OciImageConfig};
use anyhow::{Context, Result, bail};
use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{BufReader, Read, Write};
use std::path::{Component, Path, PathBuf};
use tar::{Archive, Builder, EntryType, Header};
use uuid::Uuid;

const OCI_LAYOUT_VERSION: &str = "1.0.0";
const OCI_MANIFEST_MEDIA_TYPE: &str = "application/vnd.oci.image.manifest.v1+json";
const OCI_CONFIG_MEDIA_TYPE: &str = "application/vnd.oci.image.config.v1+json";
const OCI_LAYER_GZIP_MEDIA_TYPE: &str = "application/vnd.oci.image.layer.v1.tar+gzip";
const OCI_REF_ANNOTATION: &str = "org.opencontainers.image.ref.name";

/// Result of exporting a local rootfs image directory to an OCI archive tarball.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SaveReport {
    pub image_ref: String,
    pub output_path: PathBuf,
    pub bytes_written: u64,
    pub layer_digest: String,
}

/// Result of importing an OCI archive tarball into a local images directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadReport {
    pub image_ref: String,
    pub rootfs_path: PathBuf,
    pub layer_count: usize,
    pub has_config: bool,
}

#[derive(Debug, Serialize, Deserialize)]
struct OciLayout {
    #[serde(rename = "imageLayoutVersion")]
    image_layout_version: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct OciIndex {
    #[serde(rename = "schemaVersion")]
    schema_version: u32,
    manifests: Vec<OciDescriptor>,
}

#[derive(Debug, Serialize, Deserialize)]
struct OciDescriptor {
    #[serde(rename = "mediaType")]
    media_type: String,
    digest: String,
    size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    annotations: Option<BTreeMap<String, String>>,
}

#[derive(Debug, Serialize, Deserialize)]
struct OciManifest {
    #[serde(rename = "schemaVersion")]
    schema_version: u32,
    #[serde(rename = "mediaType", default, skip_serializing_if = "Option::is_none")]
    media_type: Option<String>,
    config: OciDescriptor,
    layers: Vec<OciDescriptor>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct OciImageSpec {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    architecture: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    os: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    config: Option<OciRuntimeConfigSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    rootfs: Option<OciRootfsSpec>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct OciRuntimeConfigSpec {
    #[serde(
        rename = "Entrypoint",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    entrypoint: Option<Vec<String>>,
    #[serde(rename = "Cmd", default, skip_serializing_if = "Option::is_none")]
    cmd: Option<Vec<String>>,
    #[serde(rename = "Env", default, skip_serializing_if = "Vec::is_empty")]
    env: Vec<String>,
    #[serde(
        rename = "WorkingDir",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    working_dir: Option<String>,
    #[serde(rename = "User", default, skip_serializing_if = "Option::is_none")]
    user: Option<String>,
    #[serde(
        rename = "ExposedPorts",
        default,
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    exposed_ports: BTreeMap<String, serde_json::Value>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct OciRootfsSpec {
    #[serde(rename = "type")]
    rootfs_type: String,
    #[serde(default)]
    diff_ids: Vec<String>,
}

impl From<&OciImageConfig> for OciRuntimeConfigSpec {
    fn from(cfg: &OciImageConfig) -> Self {
        let mut exposed_ports = BTreeMap::new();
        for port in &cfg.exposed_ports {
            exposed_ports.insert(port.clone(), serde_json::json!({}));
        }
        Self {
            entrypoint: cfg.entrypoint.clone(),
            cmd: cfg.cmd.clone(),
            env: cfg.env.clone(),
            working_dir: cfg.working_dir.clone(),
            user: cfg.user.clone(),
            exposed_ports,
        }
    }
}

impl From<OciRuntimeConfigSpec> for OciImageConfig {
    fn from(spec: OciRuntimeConfigSpec) -> Self {
        Self {
            entrypoint: spec.entrypoint,
            cmd: spec.cmd,
            env: spec.env,
            working_dir: spec.working_dir,
            user: spec.user,
            exposed_ports: spec.exposed_ports.into_keys().collect(),
        }
    }
}

fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    let bytes = hasher.finalize();
    let mut out = String::with_capacity(64);
    for b in bytes {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn validate_sha256_digest(digest: &str) -> Result<&str> {
    let hex = digest.strip_prefix("sha256:").ok_or_else(|| {
        anyhow::anyhow!("Unsupported or missing sha256 prefix in digest: {digest:?}")
    })?;
    if hex.len() != 64 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        bail!("Invalid sha256 digest hex: {digest:?}");
    }
    Ok(hex)
}

fn verify_blob_digest(label: &str, expected_digest: &str, data: &[u8]) -> Result<()> {
    let expected_hex = validate_sha256_digest(expected_digest)?.to_ascii_lowercase();
    let actual_hex = sha256_hex(data);
    if actual_hex != expected_hex {
        bail!("{label} digest mismatch: expected sha256:{expected_hex}, got sha256:{actual_hex}");
    }
    Ok(())
}

fn should_gzip_output(output_tar: &Path) -> bool {
    let lower = output_tar
        .file_name()
        .map(|n| n.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    lower.ends_with(".gz") || lower.ends_with(".tgz")
}

fn has_gzip_magic(bytes: &[u8]) -> bool {
    bytes.len() >= 2 && bytes[0] == 0x1f && bytes[1] == 0x8b
}

fn append_bytes_entry<W: Write>(builder: &mut Builder<W>, path: &str, data: &[u8]) -> Result<()> {
    let mut header = Header::new_gnu();
    header.set_size(data.len() as u64);
    header.set_mode(0o644);
    header.set_cksum();
    builder
        .append_data(&mut header, path, data)
        .with_context(|| format!("Failed to append tar entry '{path}'"))?;
    Ok(())
}

fn build_rootfs_tar_recursive<W: Write>(
    builder: &mut Builder<W>,
    root: &Path,
    current: &Path,
) -> Result<()> {
    let mut entries: Vec<_> = fs::read_dir(current)
        .with_context(|| format!("Failed to read directory: {}", current.display()))?
        .collect::<std::io::Result<Vec<_>>>()
        .with_context(|| format!("Failed to iterate directory: {}", current.display()))?;
    entries.sort_by_key(|e| e.file_name());

    for entry in entries {
        let path = entry.path();
        let rel = path
            .strip_prefix(root)
            .with_context(|| format!("Entry {} outside root {}", path.display(), root.display()))?;

        // Exclude phantom-config.json at the root level (encoded into the OCI config blob).
        if rel == Path::new(image_config::IMAGE_CONFIG_FILE) {
            continue;
        }

        let meta = fs::symlink_metadata(&path)
            .with_context(|| format!("Failed to stat {}", path.display()))?;
        let file_type = meta.file_type();

        if file_type.is_dir() {
            let mut header = Header::new_gnu();
            header.set_entry_type(EntryType::Directory);
            header.set_size(0);
            header.set_mode(0o755);
            header.set_cksum();
            builder
                .append_data(&mut header, rel, std::io::empty())
                .with_context(|| format!("Failed to append dir {}", rel.display()))?;
            build_rootfs_tar_recursive(builder, root, &path)?;
        } else if file_type.is_symlink() {
            let target = fs::read_link(&path)
                .with_context(|| format!("Failed to read symlink {}", path.display()))?;
            let mut header = Header::new_gnu();
            header.set_entry_type(EntryType::Symlink);
            header.set_size(0);
            header.set_mode(0o777);
            builder
                .append_link(&mut header, rel, &target)
                .with_context(|| format!("Failed to append symlink {}", rel.display()))?;
        } else if file_type.is_file() {
            let mut file = File::open(&path)
                .with_context(|| format!("Failed to open file {}", path.display()))?;
            builder
                .append_file(rel, &mut file)
                .with_context(|| format!("Failed to append file {}", rel.display()))?;
        }
    }
    Ok(())
}

/// Export a local extracted image directory into a standard OCI Image Layout tarball.
///
/// Writes `.tar.gz` when `output_tar` ends with `.gz` or `.tgz`, otherwise plain `.tar`.
/// The output file is written atomically via a temporary file and rename.
pub fn save_image_tar(image_dir: &Path, image_ref: &str, output_tar: &Path) -> Result<SaveReport> {
    let _safe_name = crate::image_dir_name(image_ref)?;

    if !image_dir.is_dir() {
        bail!(
            "Image directory does not exist or is not a directory: {}",
            image_dir.display()
        );
    }

    // 1. Build uncompressed rootfs tar (excluding phantom-config.json)
    let mut layer_tar_bytes = Vec::new();
    {
        let mut tar_builder = Builder::new(&mut layer_tar_bytes);
        build_rootfs_tar_recursive(&mut tar_builder, image_dir, image_dir)?;
        tar_builder
            .finish()
            .context("Failed to finalize rootfs tar layer")?;
    }
    let diff_id = format!("sha256:{}", sha256_hex(&layer_tar_bytes));

    // 2. Gzip compress the layer tar
    let mut layer_gz_bytes = Vec::new();
    {
        let mut encoder = GzEncoder::new(&mut layer_gz_bytes, Compression::default());
        encoder
            .write_all(&layer_tar_bytes)
            .context("Failed to gzip-compress rootfs layer")?;
        encoder
            .finish()
            .context("Failed to finish gzip layer stream")?;
    }
    let layer_hex = sha256_hex(&layer_gz_bytes);
    let layer_digest = format!("sha256:{layer_hex}");

    // 3. Build OCI config blob (encoding phantom-config.json if present)
    let runtime_cfg =
        image_config::read_image_config(image_dir).map(|c| OciRuntimeConfigSpec::from(&c));
    let image_spec = OciImageSpec {
        architecture: Some("amd64".to_string()),
        os: Some("linux".to_string()),
        config: runtime_cfg,
        rootfs: Some(OciRootfsSpec {
            rootfs_type: "layers".to_string(),
            diff_ids: vec![diff_id],
        }),
    };
    let config_bytes =
        serde_json::to_vec(&image_spec).context("Failed to serialize OCI image config")?;
    let config_hex = sha256_hex(&config_bytes);
    let config_digest = format!("sha256:{config_hex}");

    // 4. Build OCI manifest blob
    let manifest = OciManifest {
        schema_version: 2,
        media_type: Some(OCI_MANIFEST_MEDIA_TYPE.to_string()),
        config: OciDescriptor {
            media_type: OCI_CONFIG_MEDIA_TYPE.to_string(),
            digest: config_digest,
            size: config_bytes.len() as u64,
            annotations: None,
        },
        layers: vec![OciDescriptor {
            media_type: OCI_LAYER_GZIP_MEDIA_TYPE.to_string(),
            digest: layer_digest.clone(),
            size: layer_gz_bytes.len() as u64,
            annotations: None,
        }],
    };
    let manifest_bytes =
        serde_json::to_vec(&manifest).context("Failed to serialize OCI manifest")?;
    let manifest_hex = sha256_hex(&manifest_bytes);
    let manifest_digest = format!("sha256:{manifest_hex}");

    // 5. Build oci-layout and index.json
    let oci_layout_bytes = serde_json::to_vec(&OciLayout {
        image_layout_version: OCI_LAYOUT_VERSION.to_string(),
    })
    .context("Failed to serialize oci-layout")?;

    let mut annotations = BTreeMap::new();
    annotations.insert(OCI_REF_ANNOTATION.to_string(), image_ref.to_string());

    let index_bytes = serde_json::to_vec(&OciIndex {
        schema_version: 2,
        manifests: vec![OciDescriptor {
            media_type: OCI_MANIFEST_MEDIA_TYPE.to_string(),
            digest: manifest_digest,
            size: manifest_bytes.len() as u64,
            annotations: Some(annotations),
        }],
    })
    .context("Failed to serialize index.json")?;

    // 6. Write archive atomically to temp file in the destination directory
    let parent = match output_tar.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    fs::create_dir_all(parent)
        .with_context(|| format!("Failed to create output directory: {}", parent.display()))?;

    let tmp_path = parent.join(format!(".oci-save-{}.tmp", Uuid::new_v4()));
    let write_res = (|| -> Result<()> {
        let file = File::create(&tmp_path)
            .with_context(|| format!("Failed to create temp archive: {}", tmp_path.display()))?;
        if should_gzip_output(output_tar) {
            let encoder = GzEncoder::new(file, Compression::default());
            let mut builder = Builder::new(encoder);
            append_bytes_entry(&mut builder, "oci-layout", &oci_layout_bytes)?;
            append_bytes_entry(&mut builder, "index.json", &index_bytes)?;
            append_bytes_entry(
                &mut builder,
                &format!("blobs/sha256/{manifest_hex}"),
                &manifest_bytes,
            )?;
            append_bytes_entry(
                &mut builder,
                &format!("blobs/sha256/{config_hex}"),
                &config_bytes,
            )?;
            append_bytes_entry(
                &mut builder,
                &format!("blobs/sha256/{layer_hex}"),
                &layer_gz_bytes,
            )?;
            let encoder = builder
                .into_inner()
                .context("Failed to finalize OCI tar archive")?;
            let mut file = encoder
                .finish()
                .context("Failed to finish gzip OCI archive")?;
            file.flush().context("Failed to flush OCI archive")?;
        } else {
            let mut builder = Builder::new(file);
            append_bytes_entry(&mut builder, "oci-layout", &oci_layout_bytes)?;
            append_bytes_entry(&mut builder, "index.json", &index_bytes)?;
            append_bytes_entry(
                &mut builder,
                &format!("blobs/sha256/{manifest_hex}"),
                &manifest_bytes,
            )?;
            append_bytes_entry(
                &mut builder,
                &format!("blobs/sha256/{config_hex}"),
                &config_bytes,
            )?;
            append_bytes_entry(
                &mut builder,
                &format!("blobs/sha256/{layer_hex}"),
                &layer_gz_bytes,
            )?;
            let mut file = builder
                .into_inner()
                .context("Failed to finalize OCI tar archive")?;
            file.flush().context("Failed to flush OCI archive")?;
        }
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    let bytes_written = fs::metadata(&tmp_path)
        .with_context(|| format!("Failed to stat temp archive: {}", tmp_path.display()))?
        .len();

    if let Err(err) = fs::rename(&tmp_path, output_tar) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err).with_context(|| {
            format!(
                "Failed to rename temp archive {} to {}",
                tmp_path.display(),
                output_tar.display()
            )
        });
    }

    Ok(SaveReport {
        image_ref: image_ref.to_string(),
        output_path: output_tar.to_path_buf(),
        bytes_written,
        layer_digest,
    })
}

fn normalize_archive_entry_key(path: &Path) -> Result<String> {
    let mut parts = Vec::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(p) => {
                let s = p.to_str().ok_or_else(|| {
                    anyhow::anyhow!("Non-UTF-8 path in OCI archive: {}", path.display())
                })?;
                parts.push(s);
            }
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                bail!("Refusing unsafe path in OCI archive: {}", path.display());
            }
        }
    }
    Ok(parts.join("/"))
}

fn validate_layer_entry_path(path: &Path) -> Result<()> {
    for comp in path.components() {
        match comp {
            Component::CurDir | Component::Normal(_) => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                bail!("Refusing unsafe layer tar entry path: {}", path.display());
            }
        }
    }
    Ok(())
}

fn extract_layer_bytes(layer_bytes: &[u8], canonical_dest: &Path) -> Result<()> {
    let reader: Box<dyn Read> = if has_gzip_magic(layer_bytes) {
        Box::new(GzDecoder::new(BufReader::new(layer_bytes)))
    } else {
        Box::new(BufReader::new(layer_bytes))
    };

    let mut archive = Archive::new(reader);
    for entry in archive
        .entries()
        .context("Failed to read layer tar entries")?
    {
        let mut entry = entry.context("Failed to read layer tar entry")?;
        let entry_type = entry.header().entry_type();
        let entry_path = entry
            .path()
            .context("Invalid path in layer tar entry")?
            .into_owned();

        // Fail closed on any `..`, leading `/`, or prefix component.
        validate_layer_entry_path(&entry_path)?;

        let resolved_entry =
            crate::normalize_within_root(canonical_dest, canonical_dest, &entry_path)?;

        if (entry_type == EntryType::Symlink || entry_type == EntryType::Link)
            && let Some(link_target) = entry
                .link_name()
                .context("Invalid link target in layer tar entry")?
        {
            let base = if entry_type == EntryType::Link {
                canonical_dest
            } else {
                resolved_entry.parent().unwrap_or(canonical_dest)
            };
            crate::normalize_within_root(canonical_dest, base, &link_target)?;
        }

        if !entry
            .unpack_in(canonical_dest)
            .with_context(|| format!("Failed to unpack layer entry: {}", entry_path.display()))?
        {
            bail!(
                "Refusing to unpack unsafe layer tar entry: {}",
                entry_path.display()
            );
        }
    }
    Ok(())
}

/// Import a standard OCI Image Layout tarball (`.tar` or gzipped `.tar.gz`,
/// auto-detected by magic bytes) into `images_root/<safe_dir_name>`.
///
/// Validates `oci-layout`, `index.json`, and SHA256 digests of every referenced
/// manifest, config, and layer blob. Rejects path traversal and escaping links.
pub fn load_image_tar(
    input_tar: &Path,
    images_root: &Path,
    override_ref: Option<&str>,
) -> Result<LoadReport> {
    let mut raw_bytes = fs::read(input_tar)
        .with_context(|| format!("Failed to read OCI archive: {}", input_tar.display()))?;
    if raw_bytes.is_empty() {
        bail!("OCI archive is empty: {}", input_tar.display());
    }

    // Auto-detect gzip compression by magic bytes 0x1f 0x8b.
    let reader: Box<dyn Read> = if has_gzip_magic(&raw_bytes) {
        Box::new(GzDecoder::new(BufReader::new(raw_bytes.as_slice())))
    } else {
        Box::new(BufReader::new(raw_bytes.as_slice()))
    };

    let mut entries_map: HashMap<String, Vec<u8>> = HashMap::new();
    {
        let mut archive = Archive::new(reader);
        for entry in archive
            .entries()
            .context("Failed to read OCI archive entries")?
        {
            let mut entry = entry.context("Failed to read OCI archive entry")?;
            let entry_type = entry.header().entry_type();
            let entry_path = entry
                .path()
                .context("Invalid path in OCI archive entry")?
                .into_owned();
            let key = normalize_archive_entry_key(&entry_path)?;
            if entry_type == EntryType::Directory || key.is_empty() {
                continue;
            }
            if entry_type != EntryType::Regular {
                bail!(
                    "Refusing non-regular entry '{}' in OCI archive layout",
                    entry_path.display()
                );
            }
            let mut buf = Vec::new();
            entry
                .read_to_end(&mut buf)
                .with_context(|| format!("Failed to read OCI archive entry '{key}'"))?;
            entries_map.insert(key, buf);
        }
    }
    raw_bytes.clear();
    drop(raw_bytes);

    // 1. Validate oci-layout
    let layout_bytes = entries_map
        .get("oci-layout")
        .ok_or_else(|| anyhow::anyhow!("Missing required 'oci-layout' in OCI archive"))?;
    let layout: OciLayout =
        serde_json::from_slice(layout_bytes).context("Invalid 'oci-layout' JSON in OCI archive")?;
    if layout.image_layout_version != OCI_LAYOUT_VERSION {
        bail!(
            "Unsupported OCI imageLayoutVersion {:?} (expected {:?})",
            layout.image_layout_version,
            OCI_LAYOUT_VERSION
        );
    }

    // 2. Parse index.json
    let index_bytes = entries_map
        .get("index.json")
        .ok_or_else(|| anyhow::anyhow!("Missing required 'index.json' in OCI archive"))?;
    let index: OciIndex =
        serde_json::from_slice(index_bytes).context("Invalid 'index.json' JSON in OCI archive")?;
    let manifest_desc = index
        .manifests
        .first()
        .ok_or_else(|| anyhow::anyhow!("OCI archive index.json contains no manifests"))?;

    let image_ref = match override_ref {
        Some(r) => r.to_string(),
        None => manifest_desc
            .annotations
            .as_ref()
            .and_then(|a| a.get(OCI_REF_ANNOTATION))
            .cloned()
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "OCI archive has no '{}' annotation and no override_ref was provided",
                    OCI_REF_ANNOTATION
                )
            })?,
    };
    let safe_name = crate::image_dir_name(&image_ref)?;

    // 3. Verify and parse manifest blob
    let manifest_hex = validate_sha256_digest(&manifest_desc.digest)?.to_ascii_lowercase();
    let manifest_key = format!("blobs/sha256/{manifest_hex}");
    let manifest_bytes = entries_map
        .get(&manifest_key)
        .ok_or_else(|| anyhow::anyhow!("Missing manifest blob '{manifest_key}'"))?;
    verify_blob_digest("Manifest", &manifest_desc.digest, manifest_bytes)?;
    let manifest: OciManifest =
        serde_json::from_slice(manifest_bytes).context("Invalid OCI manifest JSON")?;

    // 4. Verify and parse config blob
    let config_hex = validate_sha256_digest(&manifest.config.digest)?.to_ascii_lowercase();
    let config_key = format!("blobs/sha256/{config_hex}");
    let config_bytes = entries_map
        .get(&config_key)
        .ok_or_else(|| anyhow::anyhow!("Missing config blob '{config_key}'"))?;
    verify_blob_digest("Config", &manifest.config.digest, config_bytes)?;
    let image_spec: OciImageSpec =
        serde_json::from_slice(config_bytes).context("Invalid OCI image config JSON")?;

    // 5. Verify all layer blobs before creating destination staging dir
    let mut verified_layers = Vec::with_capacity(manifest.layers.len());
    for layer_desc in &manifest.layers {
        let layer_hex = validate_sha256_digest(&layer_desc.digest)?.to_ascii_lowercase();
        let layer_key = format!("blobs/sha256/{layer_hex}");
        let layer_bytes = entries_map
            .get(&layer_key)
            .ok_or_else(|| anyhow::anyhow!("Missing layer blob '{layer_key}'"))?;
        verify_blob_digest("Layer", &layer_desc.digest, layer_bytes)?;
        verified_layers.push(layer_bytes.as_slice());
    }

    // 6. Extract layers safely into staging dir under images_root
    fs::create_dir_all(images_root)
        .with_context(|| format!("Failed to create images root: {}", images_root.display()))?;
    let staging_dir = images_root.join(format!("temp-load-{safe_name}-{}", Uuid::new_v4()));
    fs::create_dir_all(&staging_dir)
        .with_context(|| format!("Failed to create staging dir: {}", staging_dir.display()))?;

    let extract_res = (|| -> Result<bool> {
        let canonical_staging = staging_dir.canonicalize().with_context(|| {
            format!(
                "Failed to canonicalize staging dir: {}",
                staging_dir.display()
            )
        })?;
        for layer_bytes in &verified_layers {
            extract_layer_bytes(layer_bytes, &canonical_staging)?;
        }

        let has_config = if let Some(spec_cfg) = image_spec.config {
            let oci_cfg = OciImageConfig::from(spec_cfg);
            image_config::write_image_config(&staging_dir, &oci_cfg)?;
            true
        } else {
            false
        };
        Ok(has_config)
    })();

    let has_config = match extract_res {
        Ok(has_cfg) => has_cfg,
        Err(err) => {
            let _ = fs::remove_dir_all(&staging_dir);
            return Err(err);
        }
    };

    // 7. Atomically move staging dir into images_root/<safe_name>
    let dest_path = images_root.join(&safe_name);
    if dest_path.exists() {
        let backup_path = images_root.join(format!("temp-old-{safe_name}-{}", Uuid::new_v4()));
        fs::rename(&dest_path, &backup_path).with_context(|| {
            format!(
                "Failed to move existing image {} aside",
                dest_path.display()
            )
        })?;
        if let Err(err) = fs::rename(&staging_dir, &dest_path) {
            let _ = fs::rename(&backup_path, &dest_path);
            let _ = fs::remove_dir_all(&staging_dir);
            return Err(err).with_context(|| {
                format!("Failed to publish loaded image to {}", dest_path.display())
            });
        }
        let _ = fs::remove_dir_all(&backup_path);
    } else if let Err(err) = fs::rename(&staging_dir, &dest_path) {
        let _ = fs::remove_dir_all(&staging_dir);
        return Err(err)
            .with_context(|| format!("Failed to publish loaded image to {}", dest_path.display()));
    }

    Ok(LoadReport {
        image_ref,
        rootfs_path: dest_path,
        layer_count: verified_layers.len(),
        has_config,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(label: &str) -> Self {
            static COUNTER: AtomicU32 = AtomicU32::new(0);
            let n = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "phantom-oci-archive-test-{label}-{}-{n}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).expect("create temp dir");
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn create_sample_image(dir: &Path) -> OciImageConfig {
        fs::create_dir_all(dir.join("bin")).unwrap();
        fs::create_dir_all(dir.join("etc")).unwrap();
        fs::write(dir.join("bin/hello"), b"#!/bin/sh\necho hi\n").unwrap();
        fs::write(dir.join("etc/motd"), b"welcome to phantom").unwrap();
        let cfg = OciImageConfig {
            entrypoint: Some(vec!["/bin/hello".to_string()]),
            cmd: Some(vec!["--flag".to_string()]),
            env: vec!["FOO=bar".to_string()],
            working_dir: Some("/app".to_string()),
            user: Some("1000:1000".to_string()),
            exposed_ports: vec!["8080/tcp".to_string()],
        };
        image_config::write_image_config(dir, &cfg).unwrap();
        cfg
    }

    #[test]
    fn test_save_and_load_plain_tar_roundtrip() {
        let tmp = TempDir::new("plain");
        let src_img = tmp.path().join("src-img");
        let expected_cfg = create_sample_image(&src_img);
        let tar_path = tmp.path().join("image.tar");
        let images_root = tmp.path().join("images");

        let save = save_image_tar(&src_img, "myorg/app:v1", &tar_path).unwrap();
        assert_eq!(save.image_ref, "myorg/app:v1");
        assert!(save.bytes_written > 0);
        assert!(save.layer_digest.starts_with("sha256:"));

        let load = load_image_tar(&tar_path, &images_root, None).unwrap();
        assert_eq!(load.image_ref, "myorg/app:v1");
        assert_eq!(load.layer_count, 1);
        assert!(load.has_config);
        assert_eq!(
            fs::read(load.rootfs_path.join("etc/motd")).unwrap(),
            b"welcome to phantom"
        );
        let loaded_cfg = image_config::read_image_config(&load.rootfs_path).unwrap();
        assert_eq!(loaded_cfg, expected_cfg);
    }

    #[test]
    fn test_save_and_load_gzip_tar_roundtrip() {
        let tmp = TempDir::new("gzip");
        let src_img = tmp.path().join("src-img");
        let expected_cfg = create_sample_image(&src_img);
        let tar_path = tmp.path().join("image.tar.gz");
        let images_root = tmp.path().join("images");

        let save = save_image_tar(&src_img, "alpine:3.20", &tar_path).unwrap();
        let magic = fs::read(&tar_path).unwrap();
        assert!(has_gzip_magic(&magic));
        assert!(save.bytes_written > 0);

        let load = load_image_tar(&tar_path, &images_root, Some("override/app:latest")).unwrap();
        assert_eq!(load.image_ref, "override/app:latest");
        assert_eq!(load.layer_count, 1);
        assert!(load.has_config);
        assert_eq!(
            fs::read(load.rootfs_path.join("bin/hello")).unwrap(),
            b"#!/bin/sh\necho hi\n"
        );
        assert_eq!(
            image_config::read_image_config(&load.rootfs_path).unwrap(),
            expected_cfg
        );
    }

    #[test]
    fn test_save_rejects_invalid_image_ref() {
        let tmp = TempDir::new("badref");
        let src_img = tmp.path().join("src-img");
        create_sample_image(&src_img);
        let tar_path = tmp.path().join("out.tar");

        for bad in ["", "a\0b", "../escape", "/abs"] {
            assert!(
                save_image_tar(&src_img, bad, &tar_path).is_err(),
                "expected {bad:?} to be rejected"
            );
        }
    }

    #[test]
    fn test_load_rejects_digest_mismatch() {
        let tmp = TempDir::new("digest-mismatch");
        let tar_path = tmp.path().join("tampered.tar");
        let images_root = tmp.path().join("images");

        let bad_layer = b"corrupted layer bytes";
        let claimed_layer_hex = sha256_hex(b"different content");
        let claimed_layer_digest = format!("sha256:{claimed_layer_hex}");

        let cfg_bytes = serde_json::to_vec(&OciImageSpec::default()).unwrap();
        let cfg_hex = sha256_hex(&cfg_bytes);

        let manifest = OciManifest {
            schema_version: 2,
            media_type: Some(OCI_MANIFEST_MEDIA_TYPE.to_string()),
            config: OciDescriptor {
                media_type: OCI_CONFIG_MEDIA_TYPE.to_string(),
                digest: format!("sha256:{cfg_hex}"),
                size: cfg_bytes.len() as u64,
                annotations: None,
            },
            layers: vec![OciDescriptor {
                media_type: OCI_LAYER_GZIP_MEDIA_TYPE.to_string(),
                digest: claimed_layer_digest,
                size: bad_layer.len() as u64,
                annotations: None,
            }],
        };
        let manifest_bytes = serde_json::to_vec(&manifest).unwrap();
        let manifest_hex = sha256_hex(&manifest_bytes);

        let mut ann = BTreeMap::new();
        ann.insert(OCI_REF_ANNOTATION.to_string(), "test:bad".to_string());
        let index_bytes = serde_json::to_vec(&OciIndex {
            schema_version: 2,
            manifests: vec![OciDescriptor {
                media_type: OCI_MANIFEST_MEDIA_TYPE.to_string(),
                digest: format!("sha256:{manifest_hex}"),
                size: manifest_bytes.len() as u64,
                annotations: Some(ann),
            }],
        })
        .unwrap();
        let layout_bytes = br#"{"imageLayoutVersion":"1.0.0"}"#;

        let file = File::create(&tar_path).unwrap();
        let mut builder = Builder::new(file);
        append_bytes_entry(&mut builder, "oci-layout", layout_bytes).unwrap();
        append_bytes_entry(&mut builder, "index.json", &index_bytes).unwrap();
        append_bytes_entry(
            &mut builder,
            &format!("blobs/sha256/{manifest_hex}"),
            &manifest_bytes,
        )
        .unwrap();
        append_bytes_entry(&mut builder, &format!("blobs/sha256/{cfg_hex}"), &cfg_bytes).unwrap();
        append_bytes_entry(
            &mut builder,
            &format!("blobs/sha256/{claimed_layer_hex}"),
            bad_layer,
        )
        .unwrap();
        builder.finish().unwrap();

        let err = load_image_tar(&tar_path, &images_root, None).unwrap_err();
        assert!(
            err.to_string().contains("digest mismatch"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn test_load_rejects_path_traversal_layer_entry() {
        let tmp = TempDir::new("traversal");
        let tar_path = tmp.path().join("evil.tar");
        let images_root = tmp.path().join("images");

        // Create a layer tar with a raw "../escaped.txt" entry.
        let mut layer_tar = Vec::new();
        {
            let mut b = Builder::new(&mut layer_tar);
            let contents = b"evil";
            let mut header = Header::new_gnu();
            header.set_size(contents.len() as u64);
            header.set_mode(0o644);
            let name = b"../escaped.txt";
            header.as_old_mut().name[..name.len()].copy_from_slice(name);
            header.set_cksum();
            b.append(&header, &contents[..]).unwrap();
            b.finish().unwrap();
        }
        let mut layer_gz = Vec::new();
        {
            let mut enc = GzEncoder::new(&mut layer_gz, Compression::default());
            enc.write_all(&layer_tar).unwrap();
            enc.finish().unwrap();
        }
        let layer_hex = sha256_hex(&layer_gz);

        let cfg_bytes = serde_json::to_vec(&OciImageSpec::default()).unwrap();
        let cfg_hex = sha256_hex(&cfg_bytes);

        let manifest = OciManifest {
            schema_version: 2,
            media_type: Some(OCI_MANIFEST_MEDIA_TYPE.to_string()),
            config: OciDescriptor {
                media_type: OCI_CONFIG_MEDIA_TYPE.to_string(),
                digest: format!("sha256:{cfg_hex}"),
                size: cfg_bytes.len() as u64,
                annotations: None,
            },
            layers: vec![OciDescriptor {
                media_type: OCI_LAYER_GZIP_MEDIA_TYPE.to_string(),
                digest: format!("sha256:{layer_hex}"),
                size: layer_gz.len() as u64,
                annotations: None,
            }],
        };
        let manifest_bytes = serde_json::to_vec(&manifest).unwrap();
        let manifest_hex = sha256_hex(&manifest_bytes);

        let mut ann = BTreeMap::new();
        ann.insert(OCI_REF_ANNOTATION.to_string(), "test:evil".to_string());
        let index_bytes = serde_json::to_vec(&OciIndex {
            schema_version: 2,
            manifests: vec![OciDescriptor {
                media_type: OCI_MANIFEST_MEDIA_TYPE.to_string(),
                digest: format!("sha256:{manifest_hex}"),
                size: manifest_bytes.len() as u64,
                annotations: Some(ann),
            }],
        })
        .unwrap();
        let layout_bytes = br#"{"imageLayoutVersion":"1.0.0"}"#;

        let file = File::create(&tar_path).unwrap();
        let mut builder = Builder::new(file);
        append_bytes_entry(&mut builder, "oci-layout", layout_bytes).unwrap();
        append_bytes_entry(&mut builder, "index.json", &index_bytes).unwrap();
        append_bytes_entry(
            &mut builder,
            &format!("blobs/sha256/{manifest_hex}"),
            &manifest_bytes,
        )
        .unwrap();
        append_bytes_entry(&mut builder, &format!("blobs/sha256/{cfg_hex}"), &cfg_bytes).unwrap();
        append_bytes_entry(
            &mut builder,
            &format!("blobs/sha256/{layer_hex}"),
            &layer_gz,
        )
        .unwrap();
        builder.finish().unwrap();

        let err = load_image_tar(&tar_path, &images_root, None).unwrap_err();
        assert!(
            err.to_string().contains("unsafe layer tar entry path"),
            "unexpected error: {err}"
        );
        assert!(!tmp.path().join("escaped.txt").exists());
    }
}
