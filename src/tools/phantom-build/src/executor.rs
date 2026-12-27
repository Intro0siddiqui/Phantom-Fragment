//! Build executor - Runs Fragmentfile instructions

use crate::parser::{BuildStage, Instruction};
use anyhow::{Context, Result};
use flate2::read::GzDecoder;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::Command;

/// Resolve a Fragmentfile-supplied path inside `root`.
///
/// Absolute paths are treated as relative to `root` (like Docker), and any
/// `..` component that would escape `root` is rejected instead of being
/// allowed to reach the host filesystem.
fn resolve_within(root: &Path, path: &str) -> Result<PathBuf> {
    let root = root.to_path_buf();
    let mut out = root.clone();

    for component in Path::new(path).components() {
        match component {
            Component::Prefix(_) | Component::RootDir | Component::CurDir => {}
            Component::ParentDir => {
                if out == root {
                    anyhow::bail!(
                        "Path '{}' escapes the build root '{}'",
                        path,
                        root.display()
                    );
                }
                out.pop();
            }
            Component::Normal(part) => out.push(part),
        }
    }

    Ok(out)
}

/// Ensure that `dest` (and its deepest existing ancestor) does not traverse
/// symlinks escaping `root`.
fn ensure_dest_within_root(root: &Path, dest: &Path) -> Result<()> {
    let canonical_root = root
        .canonicalize()
        .with_context(|| format!("Failed to canonicalize rootfs dir: {}", root.display()))?;

    let mut check = dest;
    while !check.exists() && check.symlink_metadata().is_err() {
        match check.parent() {
            Some(parent) => check = parent,
            None => break,
        }
    }

    if let Ok(meta) = check.symlink_metadata()
        && meta.file_type().is_symlink()
    {
        anyhow::bail!(
            "Destination '{}' traverses a symlink in rootfs '{}'",
            dest.display(),
            root.display()
        );
    }

    let canonical_check = check.canonicalize().with_context(|| {
        format!(
            "Failed to canonicalize destination ancestor: {}",
            check.display()
        )
    })?;

    if !canonical_check.starts_with(&canonical_root) {
        anyhow::bail!(
            "Destination '{}' escapes build rootfs '{}' via symlink",
            dest.display(),
            root.display()
        );
    }

    Ok(())
}

/// Convert an image reference or tag into a safe, single-component directory
/// name below `~/.phantom/rootfs`.
///
/// Rejects `.`/`..` and empty path segments so that `FROM ..` or `--tag ..`
/// cannot resolve outside of the rootfs directory (and be deleted by the
/// build installer).
pub(crate) fn image_dir_name(image: &str) -> Result<String> {
    let valid_segments = !image.is_empty()
        && !image.contains('\0')
        && image
            .split('/')
            .all(|segment| !segment.is_empty() && segment != "." && segment != "..");

    let simple_name = image.replace(':', "-").replace('/', "_");
    let is_single_component = matches!(
        Path::new(&simple_name).components().next(),
        Some(Component::Normal(_))
    ) && Path::new(&simple_name).components().count() == 1;

    if !valid_segments || !is_single_component {
        anyhow::bail!("Invalid image reference: {:?}", image);
    }

    Ok(simple_name)
}

/// Image configuration stored with built images
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ImageConfig {
    pub entrypoint: Option<Vec<String>>,
    pub cmd: Option<Vec<String>>,
    pub env: Vec<String>,
    pub workdir: String,
    pub user: String,
    pub labels: HashMap<String, String>,
    pub exposed_ports: Vec<u16>,
    pub volumes: Vec<String>,
}

impl Default for ImageConfig {
    fn default() -> Self {
        Self {
            entrypoint: None,
            cmd: None,
            env: vec![
                "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".to_string(),
            ],
            workdir: "/".to_string(),
            user: "root".to_string(),
            labels: HashMap::new(),
            exposed_ports: Vec::new(),
            volumes: Vec::new(),
        }
    }
}

/// Build context
pub struct BuildContext {
    /// Path to build context
    pub context_path: PathBuf,

    /// Enable layer caching
    pub enable_cache: bool,

    /// Layer cache directory
    pub cache_dir: PathBuf,

    /// Build secrets (id -> path)
    pub secrets: HashMap<String, PathBuf>,

    /// Current working directory within the image
    pub workdir: PathBuf,

    /// Environment variables for the build
    pub environment: HashMap<String, String>,

    /// Temporary rootfs for build operations
    pub build_rootfs: PathBuf,

    /// Layers created during build
    pub layers: Vec<String>,

    /// Build arguments (--build-arg values)
    pub build_args: HashMap<String, String>,

    /// Image configuration
    pub image_config: ImageConfig,
}

impl BuildContext {
    pub fn new<P: AsRef<Path>>(context_path: P) -> Self {
        let home = std::env::var("HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from("/tmp"));

        static BUILD_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let cache_dir = home.join(".phantom/build-cache");
        let unique_id = BUILD_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let build_rootfs = home.join(format!(
            ".phantom/build-tmp-{}-{}-{}",
            std::process::id(),
            nanos,
            unique_id
        ));

        Self {
            context_path: context_path.as_ref().to_path_buf(),
            enable_cache: true,
            cache_dir,
            secrets: HashMap::new(),
            workdir: PathBuf::from("/"),
            environment: HashMap::from([(
                "PATH".to_string(),
                "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".to_string(),
            )]),
            build_rootfs,
            layers: Vec::new(),
            build_args: HashMap::new(),
            image_config: ImageConfig::default(),
        }
    }
}

/// Build stage executor
pub struct BuildExecutor {
    pub context: BuildContext,
    /// Track build stages with their output directories (lowercase stage name or index -> output dir)
    pub stages: HashMap<String, PathBuf>,
    /// Current stage name being built
    pub current_stage: Option<String>,
    /// Current 0-based stage index being built
    current_stage_index: usize,
    /// Counter for assigning sequential 0-based stage indices
    next_stage_index: usize,
    /// Sibling snapshot directories created during `finalize_stage` for cleanup on drop
    stage_snapshots: Vec<PathBuf>,
}

impl Drop for BuildExecutor {
    fn drop(&mut self) {
        self.cleanup_stage_snapshots();
    }
}

impl BuildExecutor {
    pub fn new(context: BuildContext) -> Self {
        Self {
            context,
            stages: HashMap::new(),
            current_stage: None,
            current_stage_index: 0,
            next_stage_index: 0,
            stage_snapshots: Vec::new(),
        }
    }

    /// Remove all sibling stage snapshot directories created during this build.
    pub fn cleanup_stage_snapshots(&mut self) {
        for dir in self.stage_snapshots.drain(..) {
            if dir.exists()
                && let Err(e) = fs::remove_dir_all(&dir)
            {
                log::warn!(
                    "Failed to remove stage snapshot directory {}: {}",
                    dir.display(),
                    e
                );
            }
        }
    }

    /// Reset per-stage build state so subsequent stages do not inherit state from earlier stages.
    fn reset_stage_state(&mut self) {
        self.context.workdir = PathBuf::from("/");
        self.context.environment = HashMap::from([(
            "PATH".to_string(),
            "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".to_string(),
        )]);
        self.context.layers.clear();
        self.context.image_config = ImageConfig::default();
    }

    /// Execute a build stage
    pub async fn execute_stage(&mut self, stage: &BuildStage) -> Result<String> {
        let stage_index = self.next_stage_index;
        self.next_stage_index += 1;
        self.execute_stage_at(stage_index, stage).await
    }

    /// Execute a build stage at a specific 0-based stage index.
    pub async fn execute_stage_at(
        &mut self,
        stage_index: usize,
        stage: &BuildStage,
    ) -> Result<String> {
        log::info!(
            "Building stage {}: {}",
            stage_index,
            stage.name.as_deref().unwrap_or("<unnamed>")
        );
        log::info!("  Base image: {}", stage.base_image);

        // Reset per-stage state so stages are isolated from one another.
        self.reset_stage_state();
        self.current_stage = stage.name.clone();
        self.current_stage_index = stage_index;

        // Pull base image if needed
        self.pull_base_image(&stage.base_image).await?;

        // Prepare clean build rootfs
        self.prepare_build_rootfs(&stage.base_image).await?;

        // Execute each instruction
        for (i, instruction) in stage.instructions.iter().enumerate() {
            log::info!(
                "  Step {}/{}: {:?}",
                i + 1,
                stage.instructions.len(),
                instruction
            );

            // Check cache first
            if self.context.enable_cache
                && let Some(cached_layer) = self.check_cache(instruction).await?
            {
                log::info!("    → Using cached layer: {}", cached_layer);
                continue;
            }

            // Execute instruction
            self.execute_instruction(instruction).await?;
        }

        // Finalize stage - save stage output directory for multi-stage copies
        self.finalize_stage()?;

        // Return image ID (digest)
        let image_id = self.finalize_image(stage).await?;
        log::info!("✓ Built: {}", image_id);

        Ok(image_id)
    }

    /// Pull base image if not present locally
    async fn pull_base_image(&self, image: &str) -> Result<()> {
        log::info!("    Checking base image: {}", image);

        // Check if image exists locally using phantom images command
        let check = Command::new("phantom").args(["images"]).output();

        if let Ok(output) = check {
            let stdout = String::from_utf8_lossy(&output.stdout);
            if stdout.contains(image) || image == "scratch" {
                log::info!("    → Base image available locally");
                return Ok(());
            }
        }

        // Pull the image
        log::info!("    → Pulling base image...");
        // Use the current executable path to ensure we use the updated binary
        let phantom_exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("phantom"));

        let status = Command::new(phantom_exe)
            // `--` keeps a hostile `FROM` value (e.g. `--profile`) from being
            // parsed as a phantom CLI flag.
            .args(["run", "--", image, "/bin/sh", "-c", "true"])
            .status()
            .context("Failed to pull base image")?;

        if !status.success() {
            // If phantom pull fails, it might just mean no phantom command
            // For now, log a warning and continue
            log::warn!(
                "    ⚠ Could not verify base image (phantom not in PATH or image not found)"
            );
        }

        Ok(())
    }

    /// Prepare temporary rootfs for build operations
    pub async fn prepare_build_rootfs(&mut self, base_image: &str) -> Result<()> {
        // Remove any rootfs left over from a previous stage so files cannot leak.
        if self.context.build_rootfs.exists() {
            std::fs::remove_dir_all(&self.context.build_rootfs)
                .context("Failed to remove existing build rootfs directory")?;
        }

        // Create clean build rootfs directory
        std::fs::create_dir_all(&self.context.build_rootfs)
            .context("Failed to create build rootfs directory")?;

        if base_image == "scratch" {
            log::info!("    → Starting from empty rootfs (scratch)");
            return Ok(());
        }

        // Find the pulled base image
        let simple_name = image_dir_name(base_image)?;
        let home = std::env::var("HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from("/tmp"));

        let source_rootfs = home.join(".phantom").join("rootfs").join(&simple_name);

        if !source_rootfs.exists() {
            anyhow::bail!(
                "Base image rootfs not found at: {}",
                source_rootfs.display()
            );
        }

        log::info!("    → Initializing from base: {}", source_rootfs.display());

        // Recursively copy base image layout to build rootfs
        copy_dir_recursive(&source_rootfs, &self.context.build_rootfs)?;

        log::info!(
            "    → Build rootfs prepared: {}",
            self.context.build_rootfs.display()
        );
        Ok(())
    }

    /// Check if instruction result is cached
    async fn check_cache(&self, instruction: &Instruction) -> Result<Option<String>> {
        let cache_key = self.calculate_cache_key(instruction);
        let cache_file = self.context.cache_dir.join(&cache_key);

        if cache_file.exists() {
            Ok(Some(cache_key))
        } else {
            Ok(None)
        }
    }

    /// Calculate cache key for instruction
    fn calculate_cache_key(&self, instruction: &Instruction) -> String {
        let mut hasher = Sha256::new();
        hasher.update(format!("{:?}", instruction).as_bytes());
        // Include workdir and env in cache key
        hasher.update(self.context.workdir.to_string_lossy().as_bytes());
        for (k, v) in &self.context.environment {
            hasher.update(format!("{}={}", k, v).as_bytes());
        }
        format!("sha256:{}", hex::encode(hasher.finalize()))
    }

    /// Execute a single instruction
    async fn execute_instruction(&mut self, instruction: &Instruction) -> Result<()> {
        match instruction {
            Instruction::Run { command, mounts } => {
                self.execute_run(command, mounts).await?;
            }

            Instruction::Copy {
                from_stage,
                sources,
                destination,
            } => {
                for source in sources {
                    self.execute_copy(from_stage.as_deref(), source, destination)
                        .await?;
                }
            }

            Instruction::Add {
                source,
                destination,
                checksum,
            } => {
                self.execute_add(source, destination, checksum.as_deref())
                    .await?;
            }

            Instruction::Workdir { path } => {
                let path = self.substitute_vars(path);
                log::info!("    WORKDIR {}", path);
                self.context.workdir = PathBuf::from(&path);
                // Create the directory in build rootfs
                let full_path = resolve_within(&self.context.build_rootfs, &path)?;
                std::fs::create_dir_all(&full_path)
                    .context(format!("Failed to create WORKDIR: {}", path))?;
                self.context.image_config.workdir = path;
            }

            Instruction::Env { key, value } => {
                let value = self.substitute_vars(value);
                log::info!("    ENV {}={}", key, value);
                self.context
                    .image_config
                    .env
                    .push(format!("{}={}", key, value));
                self.context.environment.insert(key.clone(), value);
            }

            Instruction::Entrypoint { args } => {
                let substituted: Vec<String> =
                    args.iter().map(|a| self.substitute_vars(a)).collect();
                log::info!("    ENTRYPOINT {:?}", substituted);
                self.context.image_config.entrypoint = Some(substituted);
            }

            Instruction::Cmd { args } => {
                let substituted: Vec<String> =
                    args.iter().map(|a| self.substitute_vars(a)).collect();
                log::info!("    CMD {:?}", substituted);
                self.context.image_config.cmd = Some(substituted);
            }

            Instruction::User { user } => {
                let user = self.substitute_vars(user);
                log::info!("    USER {}", user);
                self.context.image_config.user = user;
            }

            Instruction::Arg { name, default } => {
                self.execute_arg(name, default.as_deref())?;
            }

            Instruction::Label { key, value } => {
                let value = self.substitute_vars(value);
                log::info!("    LABEL {}={}", key, value);
                self.context
                    .image_config
                    .labels
                    .insert(key.to_string(), value);
            }

            Instruction::Expose { port } => {
                log::info!("    EXPOSE {}", port);
                self.context.image_config.exposed_ports.push(*port);
            }

            Instruction::Volume { paths } => {
                log::info!("    VOLUME {:?}", paths);
                self.context
                    .image_config
                    .volumes
                    .extend(paths.iter().cloned());
            }

            Instruction::From { .. } => {
                // FROM is handled by stage management
                log::debug!("    FROM instruction (stage boundary)");
            }
        }

        Ok(())
    }

    /// Build the argv for a RUN instruction (shell form vs exec form).
    pub fn build_run_argv(&self, command: &[String]) -> Result<Vec<String>> {
        if command.is_empty() {
            anyhow::bail!("RUN command cannot be empty");
        }

        let substituted_command: Vec<String> =
            command.iter().map(|c| self.substitute_vars(c)).collect();

        if substituted_command.len() == 1 {
            // Shell form: RUN <command>
            Ok(vec![
                "/bin/sh".to_string(),
                "-c".to_string(),
                substituted_command[0].clone(),
            ])
        } else {
            // Exec form: RUN ["executable", "param1", "param2"]
            Ok(substituted_command)
        }
    }

    /// Execute RUN instruction
    async fn execute_run(&mut self, command: &[String], mounts: &[String]) -> Result<()> {
        log::info!("    RUN {}", command.join(" "));

        // Handle secret mounts
        for mount in mounts {
            log::info!("      Mount: {}", mount);
            if mount.contains("type=secret") {
                let parts: Vec<&str> = mount.split(',').collect();
                let mut secret_id = None;

                for part in parts {
                    if let Some(id) = part.strip_prefix("id=") {
                        secret_id = Some(id);
                    }
                }

                if let Some(id) = secret_id {
                    if let Some(secret_path) = self.context.secrets.get(id) {
                        log::info!(
                            "      → Mounting secret '{}' from {}",
                            id,
                            secret_path.display()
                        );
                    } else {
                        log::warn!("      ⚠ Secret '{}' not found in build context", id);
                    }
                }
            }
        }

        let argv = self.build_run_argv(command)?;
        log::debug!("      Executing in build sandbox: {:?}", argv);

        let code = crate::sandbox::run(
            &self.context.build_rootfs,
            &self.context.workdir,
            &argv,
            &self.context.environment,
        )
        .context("Failed to execute RUN command in build sandbox")?;

        if code != 0 {
            anyhow::bail!("RUN command exited with non-zero status: {}", code);
        }

        log::info!("      ✓ Command completed successfully");
        // Create a layer hash for this instruction
        let layer_hash = self.calculate_cache_key(&Instruction::Run {
            command: command.to_vec(),
            mounts: mounts.to_vec(),
        });
        self.context.layers.push(layer_hash);

        Ok(())
    }

    /// Execute COPY instruction
    async fn execute_copy(
        &mut self,
        from_stage: Option<&str>,
        source: &str,
        destination: &str,
    ) -> Result<()> {
        let source = self.substitute_vars(source);
        let destination = self.substitute_vars(destination);

        if let Some(stage_name) = from_stage {
            crate::parser::validate_stage_name(stage_name)?;
            log::info!("    COPY --from={} {} {}", stage_name, source, destination);

            // Multi-stage copy: get source from previous stage output (case-insensitive or numeric index)
            let lookup_key = stage_name.to_ascii_lowercase();
            let source_dir = self.stages.get(&lookup_key).ok_or_else(|| {
                anyhow::anyhow!(
                    "Stage '{}' not found. Available stages: {:?}",
                    stage_name,
                    self.stages.keys().collect::<Vec<_>>()
                )
            })?;

            let source_path = resolve_within(source_dir, &source)?;
            let mut dest_path = resolve_within(&self.context.build_rootfs, &destination)?;

            if !source_path.exists() {
                anyhow::bail!(
                    "Source '{}' not found in stage '{}' (looked at {})",
                    source,
                    stage_name,
                    source_path.display()
                );
            }

            // Ensure resolved source cannot escape the stage rootfs via symlinks.
            let canonical_stage = source_dir.canonicalize().with_context(|| {
                format!("Failed to canonicalize stage dir: {}", source_dir.display())
            })?;
            let canonical_source = source_path.canonicalize().with_context(|| {
                format!(
                    "Failed to canonicalize stage source '{}'",
                    source_path.display()
                )
            })?;
            if !canonical_source.starts_with(&canonical_stage) {
                anyhow::bail!(
                    "Source '{}' in stage '{}' escapes stage rootfs via symlink",
                    source,
                    stage_name
                );
            }

            // If destination ends with '/', treat as directory and append source filename
            if destination.ends_with('/')
                && let Some(file_name) = source_path.file_name()
            {
                dest_path = dest_path.join(file_name);
            }

            ensure_dest_within_root(&self.context.build_rootfs, &dest_path)?;

            // Create parent directories
            if let Some(parent) = dest_path.parent() {
                std::fs::create_dir_all(parent).context(format!(
                    "Failed to create parent directory for: {}",
                    destination
                ))?;
            }

            // Copy file or directory
            if canonical_source.is_dir() {
                copy_dir_recursive(&canonical_source, &dest_path)?;
                log::info!(
                    "      → Copied directory from stage '{}': {} -> {}",
                    stage_name,
                    source,
                    destination
                );
            } else {
                std::fs::copy(&canonical_source, &dest_path).context(format!(
                    "Failed to copy {} from stage '{}' to {}",
                    source, stage_name, destination
                ))?;
                log::info!(
                    "      → Copied from stage '{}': {} -> {}",
                    stage_name,
                    source,
                    destination
                );
            }
        } else {
            log::info!("    COPY {} {}", source, destination);

            // Resolve source path from build context (must not escape it)
            let source_path = resolve_within(&self.context.context_path, &source)?;

            // Resolve destination in build rootfs
            let mut dest_path = resolve_within(&self.context.build_rootfs, &destination)?;

            // If destination ends with /, treat as directory and append source filename
            if destination.ends_with('/')
                && let Some(file_name) = source_path.file_name()
            {
                dest_path = dest_path.join(file_name);
            }

            if source_path.exists() || source_path.symlink_metadata().is_ok() {
                let canonical_context = self.context.context_path.canonicalize().with_context(|| {
                    format!(
                        "Failed to canonicalize context dir: {}",
                        self.context.context_path.display()
                    )
                })?;
                let canonical_source = source_path.canonicalize().with_context(|| {
                    format!("Failed to canonicalize COPY source '{}'", source_path.display())
                })?;
                if !canonical_source.starts_with(&canonical_context) {
                    anyhow::bail!(
                        "Source '{}' escapes build context via symlink",
                        source
                    );
                }

                ensure_dest_within_root(&self.context.build_rootfs, &dest_path)?;

                // Create parent directories
                if let Some(parent) = dest_path.parent() {
                    std::fs::create_dir_all(parent).context(format!(
                        "Failed to create parent directory for: {}",
                        destination
                    ))?;
                }

                // Copy file or directory
                if canonical_source.is_dir() {
                    copy_dir_recursive(&canonical_source, &dest_path)?;
                    log::info!(
                        "      → Copied directory: {} -> {}",
                        canonical_source.display(),
                        dest_path.display()
                    );
                } else {
                    std::fs::copy(&canonical_source, &dest_path)
                        .context(format!("Failed to copy {} to {}", source, destination))?;
                    log::info!(
                        "      → Copied file: {} -> {}",
                        canonical_source.display(),
                        dest_path.display()
                    );
                }
            } else {
                // Handle glob patterns (simplified)
                log::warn!(
                    "      ⚠ Source not found or glob patterns not yet supported: {}",
                    source
                );
            }
        }

        // Create layer hash
        let layer_hash = self.calculate_cache_key(&Instruction::Copy {
            from_stage: from_stage.map(String::from),
            sources: vec![source],
            destination,
        });
        self.context.layers.push(layer_hash);

        Ok(())
    }

    /// Execute ADD instruction (supports URLs and tarball auto-extraction)
    async fn execute_add(
        &mut self,
        source: &str,
        destination: &str,
        checksum: Option<&str>,
    ) -> Result<()> {
        let source = self.substitute_vars(source);
        let destination = self.substitute_vars(destination);

        if source.starts_with("http://") || source.starts_with("https://") {
            // Download from URL
            log::info!("    ADD {} {}", source, destination);
            log::info!("      Downloading from URL...");

            let client = reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(60))
                .build()
                .context("Failed to create HTTP client")?;
            let response = client
                .get(&source)
                .send()
                .await
                .context(format!("Failed to download {}", source))?
                .error_for_status()
                .context(format!("HTTP error downloading {}", source))?;
            let data = response
                .bytes()
                .await
                .context(format!("Failed to read response data from {}", source))?;

            // Verify checksum if provided
            if let Some(expected) = checksum {
                let mut hasher = Sha256::new();
                hasher.update(&data);
                let actual = format!("{:x}", hasher.finalize());
                let expected_clean = expected.strip_prefix("sha256:").unwrap_or(expected);
                if !actual.eq_ignore_ascii_case(expected_clean) {
                    anyhow::bail!(
                        "Checksum mismatch for {}: expected {}, got {}",
                        source,
                        expected_clean,
                        actual
                    );
                }
                log::info!("      ✓ Checksum verified");
            }

            // Write to destination
            let dest_path = resolve_within(&self.context.build_rootfs, &destination)?;

            // Create parent directories
            if let Some(parent) = dest_path.parent() {
                fs::create_dir_all(parent).context(format!(
                    "Failed to create parent directory for: {}",
                    destination
                ))?;
            }

            // Check if it's a tarball for auto-extraction (matches supported decoders)
            let is_tarball =
                source.ends_with(".tar") || source.ends_with(".tar.gz") || source.ends_with(".tgz");

            if is_tarball {
                log::info!("      Extracting tarball...");
                self.extract_tar(&data, &dest_path, &source)?;
            } else {
                fs::write(&dest_path, &data).context(format!(
                    "Failed to write downloaded file to {}",
                    destination
                ))?;
            }

            log::info!("      ✓ Added {}", source);
        } else {
            // Local file - use COPY logic
            log::info!("    ADD {} {}", source, destination);
            self.execute_copy(None, &source, &destination).await?;
        }

        // Create layer hash
        let layer_hash = self.calculate_cache_key(&Instruction::Add {
            source,
            destination,
            checksum: checksum.map(String::from),
        });
        self.context.layers.push(layer_hash);

        Ok(())
    }

    /// Extract tarball data to destination directory
    ///
    /// Uses the `tar` crate rather than shelling out to the system `tar`
    /// binary. The crate canonicalizes member paths and rejects `..` and
    /// absolute entries, so an archive fetched by `ADD <url>` cannot write
    /// outside of the build rootfs (no zip-slip / symlink escape).
    fn extract_tar(&self, data: &[u8], dest_path: &Path, source: &str) -> Result<()> {
        use tar::Archive;

        // Create destination directory
        fs::create_dir_all(dest_path).context(format!(
            "Failed to create extraction directory: {}",
            dest_path.display()
        ))?;

        let reader: Box<dyn std::io::Read> =
            if source.ends_with(".tar.gz") || source.ends_with(".tgz") {
                Box::new(GzDecoder::new(data))
            } else {
                Box::new(data)
            };

        let mut archive = Archive::new(reader);
        archive
            .unpack(dest_path)
            .context("Failed to extract tarball")?;

        log::info!("      ✓ Tarball extracted to {}", dest_path.display());
        Ok(())
    }

    /// Execute ARG instruction
    fn execute_arg(&mut self, name: &str, default: Option<&str>) -> Result<()> {
        // Use provided --build-arg value or default
        let value = self
            .context
            .build_args
            .get(name)
            .cloned()
            .or_else(|| default.map(String::from))
            .unwrap_or_default();

        log::info!("    ARG {}={}", name, value);
        self.context.build_args.insert(name.to_string(), value);
        Ok(())
    }

    /// Substitute variables in text (${VAR} and $VAR)
    fn substitute_vars(&self, text: &str) -> String {
        let mut result = text.to_string();

        // Sort keys by descending length so `$FOO` never corrupts `$FOO_BAR`.
        let mut arg_entries: Vec<_> = self.context.build_args.iter().collect();
        arg_entries.sort_by_key(|a| std::cmp::Reverse(a.0.len()));
        for (name, value) in arg_entries {
            result = result.replace(&format!("${{{}}}", name), value);
            result = result.replace(&format!("${}", name), value);
        }

        let mut env_entries: Vec<_> = self.context.environment.iter().collect();
        env_entries.sort_by_key(|a| std::cmp::Reverse(a.0.len()));
        for (key, value) in env_entries {
            result = result.replace(&format!("${{{}}}", key), value);
            result = result.replace(&format!("${}", key), value);
        }

        result
    }

    /// Finalize stage - save stage output directory for multi-stage copies
    fn finalize_stage(&mut self) -> Result<()> {
        let stage_name = self.current_stage.take();
        let stage_index = self.current_stage_index;
        let snapshot_label = if let Some(ref name) = stage_name {
            crate::parser::validate_stage_name(name)?;
            name.to_ascii_lowercase()
        } else {
            stage_index.to_string()
        };

        // Store stage snapshot as a sibling directory outside build_rootfs
        // so copying does not recurse into itself.
        let parent = self
            .context
            .build_rootfs
            .parent()
            .ok_or_else(|| anyhow::anyhow!("Build rootfs has no parent directory"))?;
        let stage_output = parent.join(format!(
            "{}-stage-{}",
            self.context
                .build_rootfs
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("build"),
            snapshot_label
        ));
        if stage_output.exists() {
            fs::remove_dir_all(&stage_output).with_context(|| {
                format!(
                    "Failed to clean existing stage output directory: {}",
                    stage_output.display()
                )
            })?;
        }
        fs::create_dir_all(&stage_output).context(format!(
            "Failed to create stage output directory: {}",
            stage_output.display()
        ))?;

        // Copy current build rootfs to stage output
        copy_dir_recursive(&self.context.build_rootfs, &stage_output)?;

        // Register stage snapshot for cleanup on Drop
        self.stage_snapshots.push(stage_output.clone());

        // Register numeric 0-based index and (if named) lowercased stage name
        self.stages
            .insert(stage_index.to_string(), stage_output.clone());
        if let Some(name) = stage_name {
            let lower = name.to_ascii_lowercase();
            log::info!("    ✓ Stage '{}' (index {}) finalized", name, stage_index);
            self.stages.insert(lower, stage_output);
        } else {
            log::info!("    ✓ Stage {} finalized", stage_index);
        }
        Ok(())
    }

    /// Save image configuration
    pub fn save_image_config(&self, image_path: &Path) -> Result<()> {
        let config_path = image_path.join("phantom-config.json");
        fs::create_dir_all(image_path)?;
        fs::write(
            &config_path,
            serde_json::to_string_pretty(&self.context.image_config)?,
        )
        .context(format!(
            "Failed to save image config: {}",
            config_path.display()
        ))?;
        log::info!("    ✓ Saved image config: {}", config_path.display());
        Ok(())
    }

    /// Finalize image and return ID
    async fn finalize_image(&self, stage: &BuildStage) -> Result<String> {
        log::info!("    Finalizing image...");

        // Create image manifest
        let mut hasher = Sha256::new();

        // Hash base image
        hasher.update(stage.base_image.as_bytes());

        // Hash all layers
        for layer in &self.context.layers {
            hasher.update(layer.as_bytes());
        }

        // Hash environment
        for (k, v) in &self.context.environment {
            hasher.update(format!("{}={}", k, v).as_bytes());
        }

        let image_id = format!("sha256:{}", hex::encode(hasher.finalize()));

        // Save image configuration into the newly built rootfs (never mutating the base image).
        if let Err(e) = self.save_image_config(&self.context.build_rootfs) {
            log::warn!("Failed to save image config: {}", e);
        }

        // The build rootfs is seeded from the base image, including its
        // `.phantom-stamp`, which names the *base* image. Installing the
        // built tree under a new tag would leave a mismatched stamp that
        // the puller's cache validation rejects (deleting the built
        // rootfs on first run). A missing stamp is accepted as a legacy
        // unstamped tree, so drop the inherited one.
        let _ = std::fs::remove_file(self.context.build_rootfs.join(".phantom-stamp"));

        // Save cache metadata
        if self.context.enable_cache {
            let cache_metadata = self.context.cache_dir.join("metadata.json");
            std::fs::create_dir_all(&self.context.cache_dir).ok();

            // For now, just touch the file to indicate successful build
            std::fs::write(
                &cache_metadata,
                format!("{{\"last_build\": \"{}\"}}", image_id),
            )
            .ok();
        }

        log::info!("    → {} layers committed", self.context.layers.len());
        log::info!("    → Image ID: {}", &image_id[..20]);

        Ok(image_id)
    }
}

/// Helper function to copy directory recursively
fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<()> {
    std::fs::create_dir_all(dst)?;

    for entry in std::fs::read_dir(src)? {
        let entry = entry?;
        let src_path = entry.path();
        let file_name = entry.file_name();
        let file_type = entry.file_type()?;

        // Skip common ignore directories
        if let Some(name) = file_name.to_str()
            && (name == ".git" || name == "target" || name == "node_modules" || name == ".phantom")
        {
            continue;
        }

        let dst_path = dst.join(&file_name);

        if file_type.is_dir() {
            copy_dir_recursive(&src_path, &dst_path)?;
        } else if file_type.is_symlink() {
            // Preserve symlinks
            if let Ok(link_target) = std::fs::read_link(&src_path)
                && let Err(e) = std::os::unix::fs::symlink(&link_target, &dst_path)
            {
                log::warn!(
                    "      ⚠ Failed to create symlink {}: {}",
                    dst_path.display(),
                    e
                );
            }
        } else {
            // Use copy, but handle errors gracefully for special files
            if let Err(e) = std::fs::copy(&src_path, &dst_path) {
                log::warn!("      ⚠ Failed to copy {}: {}", src_path.display(), e);
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::Instruction;

    #[test]
    fn test_cache_key_generation() {
        let ctx = BuildContext::new(".");
        let executor = BuildExecutor::new(ctx);

        let inst1 = Instruction::Run {
            command: vec!["echo".to_string(), "hello".to_string()],
            mounts: vec![],
        };

        let inst2 = Instruction::Run {
            command: vec!["echo".to_string(), "world".to_string()],
            mounts: vec![],
        };

        let key1 = executor.calculate_cache_key(&inst1);
        let key2 = executor.calculate_cache_key(&inst2);

        // Different commands = different cache keys
        assert_ne!(key1, key2);
        assert!(key1.starts_with("sha256:"));
    }

    #[test]
    fn test_build_context_creation() {
        let ctx = BuildContext::new("/tmp/test");
        assert_eq!(ctx.context_path, PathBuf::from("/tmp/test"));
        assert!(ctx.enable_cache);
        assert_eq!(ctx.workdir, PathBuf::from("/"));
    }

    #[test]
    fn test_workdir_setting() {
        let ctx = BuildContext::new(".");
        let mut executor = BuildExecutor::new(ctx);

        // Simulate setting workdir
        executor.context.workdir = PathBuf::from("/app");
        assert_eq!(executor.context.workdir, PathBuf::from("/app"));
    }

    #[test]
    fn test_execute_run_exec_vs_shell_form() {
        let ctx = BuildContext::new(".");
        let mut executor = BuildExecutor::new(ctx);
        executor
            .context
            .environment
            .insert("MY_VAR".to_string(), "world".to_string());

        // Single element command -> shell form (/bin/sh -c)
        let shell_cmd = vec!["echo $MY_VAR".to_string()];
        let shell_args = executor.build_run_argv(&shell_cmd).unwrap();

        assert_eq!(shell_args, vec!["/bin/sh", "-c", "echo world"]);

        // Multi element command -> exec form (direct execution)
        let exec_cmd = vec!["echo".to_string(), "$MY_VAR; touch /tmp/pwned".to_string()];
        let exec_args = executor.build_run_argv(&exec_cmd).unwrap();

        // Exec form is passed directly without shell wrapping or interpretation
        assert_eq!(exec_args, vec!["echo", "world; touch /tmp/pwned"]);
    }

    #[test]
    fn test_execute_run_empty_command_validation() {
        let ctx = BuildContext::new(".");
        let executor = BuildExecutor::new(ctx);

        let empty_cmd: Vec<String> = vec![];
        let result = executor.build_run_argv(&empty_cmd);
        assert!(result.is_err());
        assert_eq!(
            result.unwrap_err().to_string(),
            "RUN command cannot be empty"
        );
    }

    #[test]
    fn test_resolve_within_allows_absolute_and_normal_paths() {
        let root = Path::new("/build/rootfs");

        assert_eq!(
            resolve_within(root, "/usr/bin/app").unwrap(),
            PathBuf::from("/build/rootfs/usr/bin/app")
        );
        assert_eq!(
            resolve_within(root, "app/./bin").unwrap(),
            PathBuf::from("/build/rootfs/app/bin")
        );
        // Interior ".." that stays inside the root is fine
        assert_eq!(
            resolve_within(root, "a/../b").unwrap(),
            PathBuf::from("/build/rootfs/b")
        );
    }

    #[test]
    fn test_resolve_within_rejects_escaping_paths() {
        let root = Path::new("/build/rootfs");

        for path in [
            "../etc/passwd",
            "/../../etc/passwd",
            "a/../../etc/passwd",
            "..",
        ] {
            let result = resolve_within(root, path);
            assert!(result.is_err(), "path '{}' should be rejected", path);
        }
    }

    #[test]
    fn test_extract_tar_does_not_escape_destination() {
        let base = std::env::temp_dir().join(format!(
            "phantom-build-tar-test-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let dest = base.join("rootfs");
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&dest).unwrap();

        // Build a tar containing a path-traversal member and an absolute member.
        // The raw header name is written directly because `Builder::append_data`
        // refuses to create archives with `..` paths.
        let mut builder = tar::Builder::new(Vec::new());
        for (name, contents) in [
            ("../escaped.txt", &b"pwned"[..]),
            ("/abs.txt", &b"absolute"[..]),
        ] {
            let mut header = tar::Header::new_gnu();
            header.set_size(contents.len() as u64);
            header.set_mode(0o644);
            {
                let raw_name = header.as_old_mut().name.as_mut();
                raw_name[..name.len()].copy_from_slice(name.as_bytes());
            }
            header.set_cksum();
            builder
                .append(&header, contents)
                .expect("failed to append test entry");
        }
        let data = builder.into_inner().unwrap();

        let executor = BuildExecutor::new(BuildContext::new("."));
        executor
            .extract_tar(&data, &dest, "test.tar")
            .expect("extraction should succeed while skipping unsafe entries");

        assert!(
            !base.join("escaped.txt").exists(),
            "tar entry escaped the destination directory"
        );
        assert!(
            !Path::new("/abs.txt").exists(),
            "absolute tar entry was written to the filesystem root"
        );
        assert!(dest.join("abs.txt").exists());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_image_dir_name_is_safe() {
        assert_eq!(image_dir_name("alpine:3.18").unwrap(), "alpine-3.18");
        assert_eq!(
            image_dir_name("ghcr.io/user/app:v1").unwrap(),
            "ghcr.io_user_app-v1"
        );
    }

    #[test]
    fn test_image_dir_name_rejects_traversal() {
        for name in ["..", ".", "../..", "../../etc", "/etc/passwd", "", "a\0b"] {
            assert!(
                image_dir_name(name).is_err(),
                "image reference {:?} should be rejected",
                name
            );
        }
    }

    #[test]
    fn test_copy_destination_cannot_escape_rootfs() {
        // Exercise the same resolution used by COPY/ADD destinations.
        let root = Path::new("/build/rootfs");
        assert!(resolve_within(root, "../../../home/user/.ssh/authorized_keys").is_err());
    }

    #[tokio::test]
    async fn test_copy_from_stage_copies_safely_and_rejects_unknown_or_traversal() {
        let base = std::env::temp_dir().join(format!(
            "phantom-build-multistage-test-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&base);
        let stage_dir = base.join("stage-builder");
        let rootfs_dir = base.join("final-rootfs");
        fs::create_dir_all(stage_dir.join("out")).unwrap();
        fs::create_dir_all(&rootfs_dir).unwrap();
        fs::write(stage_dir.join("out/app"), b"compiled-binary").unwrap();

        let mut ctx = BuildContext::new(&base);
        ctx.build_rootfs = rootfs_dir.clone();
        let mut executor = BuildExecutor::new(ctx);
        executor
            .stages
            .insert("builder".to_string(), stage_dir.clone());

        // Happy path with trailing slash
        executor
            .execute_copy(Some("builder"), "/out/app", "/usr/local/bin/")
            .await
            .unwrap();
        assert_eq!(
            fs::read(rootfs_dir.join("usr/local/bin/app")).unwrap(),
            b"compiled-binary"
        );

        // Unknown stage fails closed
        let err = executor
            .execute_copy(Some("missing"), "/out/app", "/app")
            .await
            .unwrap_err();
        assert!(err.to_string().contains("Stage 'missing' not found"));

        // Source traversal fails closed
        assert!(
            executor
                .execute_copy(Some("builder"), "../../etc/passwd", "/passwd")
                .await
                .is_err()
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn test_multistage_execution_isolation_and_cleanup() {
        let base = std::env::temp_dir().join(format!(
            "phantom-build-w1b-multistage-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&base);
        let ctx_dir = base.join("ctx");
        fs::create_dir_all(&ctx_dir).unwrap();
        fs::write(ctx_dir.join("artifact.txt"), b"from-stage-0").unwrap();

        let ff = crate::parser::Fragmentfile::from_string(
            r#"
FROM scratch AS Builder
WORKDIR /build
ENV STAGE_ONLY=secret
COPY artifact.txt /build/artifact.txt

FROM scratch AS Runtime
COPY --from=builder /build/artifact.txt /app/from-name.txt
COPY --from=0 /build/artifact.txt /app/from-index.txt
"#,
        )
        .unwrap();
        let stages = ff.stages();

        let mut ctx = BuildContext::new(&ctx_dir);
        ctx.build_rootfs = base.join("rootfs");
        ctx.enable_cache = false;

        let snapshot_path;
        {
            let mut executor = BuildExecutor::new(ctx);
            executor.execute_stage_at(0, &stages[0]).await.unwrap();
            assert_eq!(executor.context.workdir, PathBuf::from("/build"));
            assert_eq!(
                executor.context.environment.get("STAGE_ONLY").map(String::as_str),
                Some("secret")
            );
            snapshot_path = executor.stages.get("builder").unwrap().clone();
            assert!(snapshot_path.exists());

            executor.execute_stage_at(1, &stages[1]).await.unwrap();
            // Stage 1 must not inherit Stage 0's workdir, env, or files
            assert_eq!(executor.context.workdir, PathBuf::from("/"));
            assert!(!executor.context.environment.contains_key("STAGE_ONLY"));
            assert!(!executor.context.build_rootfs.join("build/artifact.txt").exists());
            assert_eq!(
                fs::read(executor.context.build_rootfs.join("app/from-name.txt")).unwrap(),
                b"from-stage-0"
            );
            assert_eq!(
                fs::read(executor.context.build_rootfs.join("app/from-index.txt")).unwrap(),
                b"from-stage-0"
            );
        }

        // Snapshot directory must be cleaned up on Drop
        assert!(
            !snapshot_path.exists(),
            "stage snapshot {:?} was not cleaned up on Drop",
            snapshot_path
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn test_finalize_image_does_not_mutate_base_image_config() {
        let base = std::env::temp_dir().join(format!(
            "phantom-build-w1b-basecfg-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&base);
        let rootfs_dir = base.join("build-rootfs");
        fs::create_dir_all(&rootfs_dir).unwrap();

        let base_img_dir = std::env::var("HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from("/tmp"))
            .join(".phantom")
            .join("rootfs")
            .join("nonexistent-w1b-base-test-img");
        let _ = fs::remove_dir_all(&base_img_dir);

        let mut ctx = BuildContext::new(&base);
        ctx.build_rootfs = rootfs_dir.clone();
        ctx.image_config.user = "appuser".to_string();
        let executor = BuildExecutor::new(ctx);

        let stage = BuildStage {
            name: None,
            base_image: "nonexistent-w1b-base-test-img".to_string(),
            instructions: vec![],
        };
        executor.finalize_image(&stage).await.unwrap();

        // Must write into build_rootfs, never into the base image directory.
        assert!(rootfs_dir.join("phantom-config.json").exists());
        assert!(!base_img_dir.exists());

        let _ = fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn test_plain_copy_rejects_symlink_escape() {
        let base = std::env::temp_dir().join(format!(
            "phantom-build-w1b-symlink-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&base);
        let ctx_dir = base.join("ctx");
        let rootfs_dir = base.join("rootfs");
        let outside = base.join("outside");
        fs::create_dir_all(&ctx_dir).unwrap();
        fs::create_dir_all(&rootfs_dir).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("secret.txt"), b"top-secret").unwrap();
        fs::write(ctx_dir.join("ok.txt"), b"ok").unwrap();

        // Source symlink escaping build context
        std::os::unix::fs::symlink(outside.join("secret.txt"), ctx_dir.join("escape.txt"))
            .unwrap();
        // Destination parent symlink escaping build rootfs
        std::os::unix::fs::symlink(&outside, rootfs_dir.join("escape-dir")).unwrap();

        let mut ctx = BuildContext::new(&ctx_dir);
        ctx.build_rootfs = rootfs_dir;
        let mut executor = BuildExecutor::new(ctx);

        assert!(
            executor
                .execute_copy(None, "escape.txt", "/dest.txt")
                .await
                .is_err(),
            "source symlink escape must be rejected"
        );
        assert!(
            executor
                .execute_copy(None, "ok.txt", "/escape-dir/pwned.txt")
                .await
                .is_err(),
            "destination parent symlink escape must be rejected"
        );
        assert!(!outside.join("pwned.txt").exists());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_substitute_vars_longest_key_first() {
        let mut ctx = BuildContext::new(".");
        ctx.environment.insert("FOO".to_string(), "short".to_string());
        ctx.environment
            .insert("FOO_BAR".to_string(), "long".to_string());
        let executor = BuildExecutor::new(ctx);

        assert_eq!(executor.substitute_vars("$FOO_BAR $FOO"), "long short");
        assert_eq!(executor.substitute_vars("${FOO_BAR} ${FOO}"), "long short");
    }
}
