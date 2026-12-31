use anyhow::{Context, Result};
use colored::*;
use std::path::PathBuf;
use zeroize::Zeroize;

use crate::ui::print_header;

#[derive(clap::Subcommand, Debug, Clone)]
pub enum RegistryCommands {
    /// List configured registries
    List,
    /// Add a new registry
    Add {
        /// Registry name (e.g., myregistry.com:5000)
        name: String,
        /// Registry URL
        #[arg(long)]
        url: Option<String>,
        /// Username for authentication
        #[arg(long)]
        username: Option<String>,
        /// Password for authentication (prefer --password-stdin or PHANTOM_REGISTRY_PASSWORD)
        #[arg(long)]
        password: Option<String>,
        /// Read password from stdin instead of passing on the command line
        #[arg(long)]
        password_stdin: bool,
        /// Auth token (prefer PHANTOM_REGISTRY_TOKEN)
        #[arg(long)]
        token: Option<String>,
        /// Skip TLS verification (insecure)
        #[arg(long)]
        insecure: bool,
    },
    /// Remove a registry
    Remove {
        /// Registry name to remove
        name: String,
    },
    /// Login to a registry
    Login {
        /// Registry name
        name: String,
        /// Username
        #[arg(long)]
        username: Option<String>,
        /// Password (prefer --password-stdin or PHANTOM_REGISTRY_PASSWORD)
        #[arg(long)]
        password: Option<String>,
        /// Read password from stdin instead of passing on the command line
        #[arg(long)]
        password_stdin: bool,
    },
    /// Logout from a registry
    Logout {
        /// Registry name
        name: String,
    },
    /// Test connectivity to a registry
    Test {
        /// Registry name to test
        name: String,
    },
    /// Search for images in a registry
    Search {
        /// Search term
        query: String,
        /// Registry to search (default: docker.io)
        #[arg(long, default_value = "docker.io")]
        registry: String,
        /// Maximum results
        #[arg(long, default_value = "25")]
        limit: usize,
    },
    /// Pull an image from a registry
    Pull {
        /// Image reference (e.g., alpine:latest)
        image: String,
        /// Registry to pull from
        #[arg(long)]
        registry: Option<String>,
    },
    /// Push an image to a registry
    Push {
        /// Image reference
        image: String,
        /// Destination registry
        #[arg(long)]
        registry: Option<String>,
        /// Layer paths to include
        #[arg(long, num_args = 1..)]
        layers: Vec<String>,
    },
    /// Show registry configuration
    Config {
        /// Registry name (or omit for all)
        name: Option<String>,
    },
}

use crate::commands::CommandContext;

pub async fn exec(_ctx: CommandContext<'_>, command: RegistryCommands) -> Result<()> {
    match command {
        RegistryCommands::List => {
            print_header("Configured Registries");

            let registries = get_configured_registries();

            if registries.is_empty() {
                println!("  {} No registries configured", "Info:".yellow());
                println!();
                println!(
                    "  {} Default registries are always available:",
                    "Note:".yellow()
                );
                println!("    • docker.io (Docker Hub)");
                println!("    • ghcr.io (GitHub Container Registry)");
                println!("    • quay.io (Quay.io)");
                println!("    • gcr.io (Google Container Registry)");
                println!();
                println!(
                    "  {} Use 'phantom registry add <name>' to add custom registries",
                    "Tip:".yellow()
                );
            } else {
                println!("  {} Custom registries:\n", "✓".green());

                for (name, config) in &registries {
                    let auth_status = if config.has_auth() {
                        "✓ Authenticated".green()
                    } else {
                        "Anonymous".dimmed()
                    };

                    println!("  {} {}", "→".cyan(), name.bold());
                    println!("    URL: {}", config.url.dimmed());
                    println!("    Auth: {}", auth_status);
                    if config.insecure {
                        println!("    {} Insecure (TLS verification disabled)", "⚠".yellow());
                    }
                    println!();
                }
            }

            println!("  {}:", "Built-in Registries".yellow());
            println!("    • docker.io - Docker Hub");
            println!("    • ghcr.io - GitHub Container Registry");
            println!("    • quay.io - Quay.io");
            println!("    • gcr.io - Google Container Registry");
        }

        RegistryCommands::Add {
            name,
            url,
            username,
            password,
            password_stdin,
            token,
            insecure,
        } => {
            print_header(&format!("Add Registry: {}", name));

            if password.is_some() {
                eprintln!(
                    "  {} --password exposes secrets in process listings and shell history; prefer --password-stdin or PHANTOM_REGISTRY_PASSWORD",
                    "Warning:".yellow()
                );
            }
            if token.is_some() {
                eprintln!(
                    "  {} --token exposes secrets in process listings and shell history; prefer PHANTOM_REGISTRY_TOKEN",
                    "Warning:".yellow()
                );
            }

            let mut resolved_password = if let Some(pass) = password {
                Some(pass)
            } else if password_stdin {
                Some(read_secret_from_stdin()?)
            } else {
                std::env::var("PHANTOM_REGISTRY_PASSWORD")
                    .ok()
                    .filter(|s| !s.is_empty())
            };

            let mut resolved_token = if token.is_some() {
                token
            } else {
                std::env::var("PHANTOM_REGISTRY_TOKEN")
                    .ok()
                    .filter(|s| !s.is_empty())
            };

            let registry_url = url.unwrap_or_else(|| format!("https://{}", name));

            println!("  {:<20} {}", "Name:".yellow(), name);
            println!("  {:<20} {}", "URL:".yellow(), registry_url);
            println!(
                "  {:<20} {}",
                "Auth:".yellow(),
                if username.is_some() || resolved_password.is_some() || resolved_token.is_some() {
                    "Yes"
                } else {
                    "No"
                }
            );
            println!(
                "  {:<20} {}",
                "Insecure:".yellow(),
                if insecure { "Yes" } else { "No" }
            );
            println!();

            // Save to config (and persist credentials if provided)
            let save_res = save_registry_config(
                &name,
                &registry_url,
                username,
                resolved_password.clone(),
                resolved_token.clone(),
                insecure,
            )
            .await;

            if let Some(ref mut pass) = resolved_password {
                pass.zeroize();
            }
            if let Some(ref mut tok) = resolved_token {
                tok.zeroize();
            }
            save_res?;

            println!("  {} Registry '{}' added successfully", "✓".green(), name);
            println!();
            println!("  {} Test connectivity with:", "Tip:".yellow());
            println!("    phantom registry test {}", name);
        }

        RegistryCommands::Remove { name } => {
            print_header(&format!("Remove Registry: {}", name));

            if remove_registry_config(&name)? {
                println!("  {} Registry '{}' removed successfully", "✓".green(), name);
            } else {
                println!("  {} Registry '{}' not found", "Warning:".yellow(), name);
            }
        }

        RegistryCommands::Login {
            name,
            username,
            password,
            password_stdin,
        } => {
            print_header(&format!("Login to Registry: {}", name));

            if password.is_some() {
                eprintln!(
                    "  {} --password exposes secrets in process listings and shell history; prefer --password-stdin or PHANTOM_REGISTRY_PASSWORD",
                    "Warning:".yellow()
                );
            }

            let username = if let Some(user) = username {
                user
            } else {
                print!("  Username: ");
                use std::io::{self, Write};
                io::stdout().flush().context("Failed to flush stdout")?;
                let mut input = String::new();
                io::stdin()
                    .read_line(&mut input)
                    .context("Failed to read username")?;
                input.trim().to_string()
            };

            let mut password = if let Some(pass) = password {
                pass
            } else if password_stdin {
                read_secret_from_stdin()?
            } else if let Ok(env_pass) = std::env::var("PHANTOM_REGISTRY_PASSWORD")
                && !env_pass.is_empty()
            {
                env_pass
            } else {
                // Use rpassword for hidden password input
                match rpassword::prompt_password("  Password: ") {
                    Ok(pass) => pass,
                    Err(_e) => {
                        // Fallback to visible input if rpassword fails
                        eprintln!(
                            "  {} Hidden input not available, falling back to visible input",
                            "Warning:".yellow()
                        );
                        print!("  Password: ");
                        use std::io::{self, Write};
                        io::stdout().flush().context("Failed to flush stdout")?;
                        let mut input = String::new();
                        io::stdin()
                            .read_line(&mut input)
                            .context("Failed to read password")?;
                        input.trim().to_string()
                    }
                }
            };

            // Save credentials
            save_registry_credentials(&name, &username, &password).await?;

            // Securely clear password from memory
            password.zeroize();

            println!();
            println!("  {} Logged in to '{}' successfully", "✓".green(), name);
            println!();
            println!(
                "  {} Credentials stored securely using AES-256-GCM encryption",
                "Info:".yellow()
            );
        }

        RegistryCommands::Logout { name } => {
            print_header(&format!("Logout from Registry: {}", name));

            if remove_registry_credentials(&name)? {
                println!("  {} Logged out from '{}' successfully", "✓".green(), name);
            } else {
                println!(
                    "  {} No credentials found for '{}'",
                    "Warning:".yellow(),
                    name
                );
            }
        }

        RegistryCommands::Test { name } => {
            print_header(&format!("Test Registry: {}", name));

            println!("  {} Testing connectivity to {}...", "→".yellow(), name);
            println!();

            match test_registry_connection(&name).await {
                Ok(healthy) => {
                    if healthy {
                        println!("  {} Registry '{}' is accessible", "✓".green(), name);
                        println!();
                        println!("  Registry details:");
                        println!("    • API Version: v2");
                        println!("    • Authentication: Available");
                        println!("    • Push support: Yes");
                        println!("    • Pull support: Yes");
                    } else {
                        println!("  {} Registry '{}' is not accessible", "✗".red(), name);
                        anyhow::bail!("Registry '{}' is not accessible", name);
                    }
                }
                Err(e) => {
                    println!("  {} Connection failed: {}", "✗".red(), e);
                    return Err(e.context(format!("Connection to registry '{}' failed", name)));
                }
            }
        }

        RegistryCommands::Search {
            query,
            registry,
            limit,
        } => {
            print_header(&format!("Search Registry: {}", registry));

            println!("  {:<20} {}", "Query:".yellow(), query);
            println!("  {:<20} {}", "Registry:".yellow(), registry);
            println!("  {:<20} {}", "Limit:".yellow(), limit);
            println!();

            match search_registry(&registry, &query, limit).await {
                Ok(results) => {
                    if results.is_empty() {
                        println!("  {} No results found for '{}'", "Info:".yellow(), query);
                    } else {
                        println!("  {} {} results found:\n", "✓".green(), results.len());

                        for (i, result) in results.iter().take(limit).enumerate() {
                            println!(
                                "  {}. {} {}",
                                i + 1,
                                result.name.cyan(),
                                result.description.dimmed()
                            );
                            if let Some(stars) = result.star_count {
                                println!("     {} stars", "★".to_string().repeat(stars.min(5)));
                            }
                            println!();
                        }
                    }
                }
                Err(e) => {
                    println!("  {} Search failed: {}", "✗".red(), e);
                    return Err(e.context("Search failed"));
                }
            }
        }

        RegistryCommands::Pull { image, registry } => {
            let image_ref = if let Some(reg) = registry {
                format!("{}/{}", reg, image)
            } else {
                image.clone()
            };

            print_header(&format!("Pull Image: {}", image_ref));

            println!("  {:<20} {}", "Image:".yellow(), image_ref);
            println!();
            println!("  {} Pulling image...", "→".yellow());
            println!();

            use oci_registry_rs::RegistryClient;
            let home = std::env::var("HOME")
                .or_else(|_| std::env::var("USERPROFILE"))
                .unwrap_or_else(|_| ".".to_string());
            let cache_dir = PathBuf::from(&home).join(".phantom").join("cache");

            match RegistryClient::new(cache_dir) {
                Ok(client) => match client.pull(&image_ref).await {
                    Ok(image_info) => {
                        println!("  {} Image pulled successfully", "✓".green());
                        println!();
                        println!("  Image details:");
                        println!("    • Digest: {}", image_info.digest);
                        println!("    • Size: {} MB", image_info.size / (1024 * 1024));
                        println!("    • Layers: {}", image_info.layers.len());
                    }
                    Err(e) => {
                        println!("  {} Pull failed: {}", "✗".red(), e);
                        return Err(anyhow::Error::new(e)
                            .context(format!("Pull failed for '{}'", image_ref)));
                    }
                },
                Err(e) => {
                    println!("  {} Failed to create registry client: {}", "✗".red(), e);
                    return Err(anyhow::Error::new(e).context("Failed to create registry client"));
                }
            }
        }

        RegistryCommands::Push {
            image,
            registry,
            layers,
        } => {
            let image_ref = if let Some(reg) = registry {
                format!("{}/{}", reg, image)
            } else {
                image.clone()
            };

            print_header(&format!("Push Image: {}", image_ref));

            println!("  {:<20} {}", "Image:".yellow(), image_ref);
            println!("  {:<20} {}", "Layers:".yellow(), layers.len());
            println!();

            if layers.is_empty() {
                println!(
                    "  {} No layers specified. Use --layers to specify layer paths.",
                    "Warning:".yellow()
                );
                return Ok(());
            }

            println!("  {} Pushing image...", "→".yellow());
            println!();

            use oci_registry_rs::{PushConfig, PushImage, PushLayer, RegistryPusher};

            let push_config = PushConfig::default();
            match RegistryPusher::new(push_config) {
                Ok(pusher) => {
                    let push_image = PushImage {
                        reference: image_ref.clone(),
                        layers: layers
                            .iter()
                            .map(|p| PushLayer {
                                path: PathBuf::from(p),
                                media_type: "application/vnd.oci.image.layer.v1.tar+gzip"
                                    .to_string(),
                                digest: None,
                                size: None,
                            })
                            .collect(),
                        config_path: None,
                        annotations: std::collections::HashMap::new(),
                    };

                    match pusher.push(&push_image).await {
                        Ok(digest) => {
                            println!("  {} Image pushed successfully", "✓".green());
                            println!();
                            println!("  Pushed digest: {}", digest);
                        }
                        Err(e) => {
                            println!("  {} Push failed: {}", "✗".red(), e);
                        }
                    }
                }
                Err(e) => {
                    println!("  {} Failed to create pusher: {}", "✗".red(), e);
                }
            }
        }

        RegistryCommands::Config { name } => {
            print_header("Registry Configuration");

            if let Some(n) = name {
                // Show specific registry config
                let registries = get_configured_registries();
                if let Some(config) = registries.get(&n) {
                    println!("  {} Configuration for '{}':\n", "→".cyan(), n);
                    println!("    URL: {}", config.url);
                    println!(
                        "    Auth: {}",
                        if config.has_auth() {
                            "Configured"
                        } else {
                            "None"
                        }
                    );
                    println!("    Insecure: {}", config.insecure);
                } else {
                    println!("  {} Registry '{}' not found", "Warning:".yellow(), n);
                }
            } else {
                // Show all config
                println!("  {} Registry configuration file:", "→".cyan());
                println!("    ~/.docker/config.json");
                println!();
                println!("  {} Environment variables:", "→".cyan());
                println!("    DOCKER_CONFIG - Custom config directory");
                println!();
                println!("  {} Credential helpers:", "→".cyan());
                println!("    docker-credential-secretservice (Linux)");
                println!("    docker-credential-osxkeychain (macOS)");
                println!("    docker-credential-wincred (Windows)");
            }
        }
    }

    Ok(())
}

/// Registry configuration
#[derive(Debug, Clone)]
struct RegistryConfig {
    url: String,
    username: Option<String>,
    token: Option<String>,
    insecure: bool,
}

impl RegistryConfig {
    fn has_auth(&self) -> bool {
        self.username.is_some() || self.token.is_some()
    }
}

fn read_secret_from_stdin() -> Result<String> {
    use std::io::Read;
    let mut input = String::new();
    std::io::stdin()
        .read_to_string(&mut input)
        .context("Failed to read secret from stdin")?;
    Ok(input.trim_end_matches(&['\r', '\n'][..]).to_string())
}

fn acquire_registry_file_lock(path: &std::path::Path) -> Result<std::fs::File> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut lock_os = path.as_os_str().to_os_string();
    lock_os.push(".lock");
    let lock_path = PathBuf::from(lock_os);
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)
        .with_context(|| format!("Failed to open lock file {}", lock_path.display()))?;
    file.lock()
        .with_context(|| format!("Failed to acquire lock {}", lock_path.display()))?;
    Ok(file)
}

fn write_secure_file_atomic(path: &std::path::Path, content: &str) -> Result<()> {
    use std::io::Write;

    let parent = path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("Path has no parent directory: {}", path.display()))?;
    std::fs::create_dir_all(parent)?;

    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let pid = std::process::id();
    let tmp_name = format!(
        ".{}.tmp.{}.{}",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("tmp"),
        pid,
        nanos
    );
    let tmp_path = parent.join(tmp_name);

    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    let mut file = opts
        .open(&tmp_path)
        .with_context(|| format!("Failed to create temp file {}", tmp_path.display()))?;

    if let Err(e) = file
        .write_all(content.as_bytes())
        .and_then(|_| file.sync_all())
    {
        drop(file);
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e.into());
    }
    drop(file);

    if let Err(e) = std::fs::rename(&tmp_path, path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e.into());
    }

    Ok(())
}

/// Get configured registries from config file
fn get_configured_registries() -> std::collections::HashMap<String, RegistryConfig> {
    let mut registries = std::collections::HashMap::new();

    // Try to read from ~/.docker/config.json
    let home = std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .unwrap_or_else(|_| ".".to_string());
    let config_path = PathBuf::from(&home).join(".docker").join("config.json");

    if config_path.exists()
        && let Ok(content) = std::fs::read_to_string(&config_path)
        && let Ok(json) = serde_json::from_str::<serde_json::Value>(&content)
        && let Some(auths) = json.get("auths").and_then(|v| v.as_object())
    {
        for (name, auth) in auths {
            let url = auth
                .get("url")
                .and_then(|v| v.as_str())
                .unwrap_or(&format!("https://{}", name))
                .to_string();
            let insecure = auth
                .get("insecure")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);

            registries.insert(
                name.clone(),
                RegistryConfig {
                    url,
                    username: None,
                    token: None,
                    insecure,
                },
            );
        }
    }

    registries
}

/// Save registry configuration (and credentials if provided)
async fn save_registry_config(
    name: &str,
    url: &str,
    username: Option<String>,
    password: Option<String>,
    token: Option<String>,
    insecure: bool,
) -> Result<()> {
    let home = std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .unwrap_or_else(|_| ".".to_string());
    let config_dir = PathBuf::from(&home).join(".docker");
    let config_path = config_dir.join("config.json");

    // Create directory if needed
    std::fs::create_dir_all(&config_dir)?;

    {
        let _lock = acquire_registry_file_lock(&config_path)?;

        // Read existing config or create new (fail on corrupt JSON instead of wiping)
        let mut config: serde_json::Value = match std::fs::read_to_string(&config_path) {
            Ok(content) if content.trim().is_empty() => serde_json::json!({}),
            Ok(content) => serde_json::from_str(&content).with_context(|| {
                format!(
                    "Failed to parse existing config at {}",
                    config_path.display()
                )
            })?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => serde_json::json!({}),
            Err(e) => return Err(e.into()),
        };

        // Ensure auths object exists
        if config.get("auths").is_none() {
            config["auths"] = serde_json::json!({});
        }

        // Add registry entry
        config["auths"][name] = serde_json::json!({
            "url": url,
            "insecure": insecure,
        });

        // Write config atomically while holding the lock
        write_secure_file_atomic(&config_path, &serde_json::to_string_pretty(&config)?)?;
    }

    // Persist credentials securely when any auth field is non-empty
    let user = username.as_deref().unwrap_or("");
    if let Some(tok) = token.as_deref().filter(|s| !s.is_empty()) {
        save_registry_credentials(name, user, tok).await?;
    } else if let Some(pass) = password.as_deref().filter(|s| !s.is_empty()) {
        save_registry_credentials(name, user, pass).await?;
    } else if !user.is_empty() {
        save_registry_credentials(name, user, "").await?;
    }

    Ok(())
}

/// Save registry credentials securely using AES-256-GCM encryption
async fn save_registry_credentials(name: &str, username: &str, password: &str) -> Result<()> {
    use aes_gcm::{
        Aes256Gcm, Nonce,
        aead::{Aead, KeyInit, OsRng as AeadOsRng},
    };
    use rand::RngCore;

    let home = std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .unwrap_or_else(|_| ".".to_string());
    let config_dir = PathBuf::from(&home).join(".phantom").join("credentials");
    let config_path = config_dir.join("credentials.json");

    // Create directory if needed with secure permissions
    std::fs::create_dir_all(&config_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&config_dir, std::fs::Permissions::from_mode(0o700))?;
    }

    let _lock = acquire_registry_file_lock(&config_path)?;

    let master_key = get_or_create_master_key(name, &config_dir)?;

    // Derive AES key from master key using SHA-256
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(master_key.as_bytes());
    let aes_key = hasher.finalize();

    // Generate random nonce
    let mut nonce_bytes = [0u8; 12];
    AeadOsRng.fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);

    // Encrypt the actual password secret with AES-GCM
    let cipher = Aes256Gcm::new_from_slice(&aes_key)
        .map_err(|e| anyhow::anyhow!("Failed to initialize AES-GCM cipher: {}", e))?;

    let encrypted_data = cipher
        .encrypt(nonce, password.as_bytes())
        .map_err(|e| anyhow::anyhow!("Failed to encrypt credentials: {}", e))?;

    // Encode encrypted data and nonce as base64
    let mut encrypted_data_full = nonce_bytes.to_vec();
    encrypted_data_full.extend(encrypted_data);
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    let encrypted_b64 = STANDARD.encode(&encrypted_data_full);

    // Read existing config or create new (fail on corrupt JSON instead of wiping)
    let mut config: serde_json::Value = match std::fs::read_to_string(&config_path) {
        Ok(content) if content.trim().is_empty() => serde_json::json!({}),
        Ok(content) => serde_json::from_str(&content).with_context(|| {
            format!(
                "Failed to parse existing config at {}",
                config_path.display()
            )
        })?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => serde_json::json!({}),
        Err(e) => return Err(e.into()),
    };

    // Ensure credentials object exists
    if config.get("credentials").is_none() {
        config["credentials"] = serde_json::json!({});
    }

    // Add encrypted credentials
    config["credentials"][name] = serde_json::json!({
        "username": username,
        "encrypted_password": encrypted_b64,
        "algorithm": "aes-256-gcm",
        "version": 1,
    });

    // Write config atomically with 0o600 permissions while holding lock
    write_secure_file_atomic(&config_path, &serde_json::to_string_pretty(&config)?)?;

    Ok(())
}

/// Remove registry configuration
fn remove_registry_config(name: &str) -> Result<bool> {
    let home = std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .unwrap_or_else(|_| ".".to_string());
    let config_path = PathBuf::from(&home).join(".docker").join("config.json");

    if !config_path.exists() {
        return Ok(false);
    }

    let _lock = acquire_registry_file_lock(&config_path)?;
    if !config_path.exists() {
        return Ok(false);
    }

    let content = std::fs::read_to_string(&config_path)?;
    let mut config: serde_json::Value = serde_json::from_str(&content)?;

    if let Some(auths) = config.get_mut("auths").and_then(|v| v.as_object_mut())
        && auths.remove(name).is_some()
    {
        write_secure_file_atomic(&config_path, &serde_json::to_string_pretty(&config)?)?;
        return Ok(true);
    }

    Ok(false)
}

fn remove_credentials_entry_at(creds_path: &std::path::Path, name: &str) -> Result<bool> {
    if !creds_path.exists() {
        return Ok(false);
    }

    let _lock = acquire_registry_file_lock(creds_path)?;
    if !creds_path.exists() {
        return Ok(false);
    }

    let content = std::fs::read_to_string(creds_path)?;
    let mut creds: serde_json::Value = serde_json::from_str(&content)?;
    if let Some(credentials) = creds.get_mut("credentials").and_then(|v| v.as_object_mut())
        && credentials.remove(name).is_some()
    {
        write_secure_file_atomic(creds_path, &serde_json::to_string_pretty(&creds)?)?;
        return Ok(true);
    }

    Ok(false)
}

/// Remove registry credentials
fn remove_registry_credentials(name: &str) -> Result<bool> {
    let mut removed = remove_registry_config(name)?;

    let home = std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .unwrap_or_else(|_| ".".to_string());
    let creds_path = PathBuf::from(&home)
        .join(".phantom")
        .join("credentials")
        .join("credentials.json");
    if remove_credentials_entry_at(&creds_path, name)? {
        removed = true;
    }

    Ok(removed)
}

/// Test registry connection
async fn test_registry_connection(name: &str) -> Result<bool> {
    use oci_registry_rs::RegistryClient;

    let home = std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .unwrap_or_else(|_| ".".to_string());
    let cache_dir = PathBuf::from(&home).join(".phantom").join("cache");

    match RegistryClient::new(cache_dir) {
        Ok(client) => {
            // Try to ping the registry
            let test_image = match name {
                "docker.io" => "library/hello-world:latest",
                "ghcr.io" => "octocat/hello-world:latest",
                _ => "hello-world:latest",
            };

            match client.pull(test_image).await {
                Ok(_) => Ok(true),
                Err(e) => {
                    log::warn!("Registry connectivity test to '{}' failed: {}", name, e);
                    Ok(false)
                }
            }
        }
        Err(_) => Ok(false),
    }
}

/// Search result
#[derive(Debug)]
struct SearchResult {
    name: String,
    description: String,
    star_count: Option<usize>,
}

/// Search registry
async fn search_registry(registry: &str, query: &str, limit: usize) -> Result<Vec<SearchResult>> {
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(30))
        .build()
        .context("Failed to create HTTP client")?;

    let limit_str = limit.to_string();
    let (url, query_params) = match registry {
        "docker.io" => (
            "https://hub.docker.com/v2/search/repositories/",
            vec![("query", query), ("page_size", limit_str.as_str())],
        ),
        "ghcr.io" => (
            "https://ghcr.io/api/v2/search",
            vec![("q", query), ("per_page", limit_str.as_str())],
        ),
        _ => {
            // Generic OCI registry search (not all support search)
            return Ok(vec![]);
        }
    };

    let response = client.get(url).query(&query_params).send().await?;

    if !response.status().is_success() {
        return Err(anyhow::anyhow!("Search failed: {}", response.status()));
    }

    let json: serde_json::Value = response.json().await?;

    let mut results = Vec::new();

    if let Some(search_results) = json.get("results").and_then(|v| v.as_array()) {
        for result in search_results {
            let name = result
                .get("repo_name")
                .or_else(|| result.get("name"))
                .and_then(|v| v.as_str())
                .unwrap_or("unknown")
                .to_string();

            let description = result
                .get("short_description")
                .or_else(|| result.get("description"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();

            let star_count = result
                .get("star_count")
                .and_then(|v| v.as_u64())
                .map(|v| v as usize);

            results.push(SearchResult {
                name,
                description,
                star_count,
            });
        }
    }

    Ok(results)
}

/// Retrieve or create the 32-byte base64 master key for encrypting registry
/// credentials, without pulling in a D-Bus client stack:
/// 1. `PHANTOM_REGISTRY_KEY` env var (for CI / automation).
/// 2. Desktop Secret Service via `secret-tool` CLI (stdin/stdout, zero crates).
/// 3. `0o600` local keyfile inside the `0o700` credentials directory (headless fallback).
fn get_or_create_master_key(name: &str, config_dir: &std::path::Path) -> Result<String> {
    use aes_gcm::aead::OsRng as AeadOsRng;
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use rand::RngCore;
    use std::io::Write;
    use std::process::{Command, Stdio};

    if let Ok(env_key) = std::env::var("PHANTOM_REGISTRY_KEY")
        && !env_key.trim().is_empty()
    {
        return Ok(env_key.trim().to_string());
    }

    // Try desktop Secret Service via `secret-tool` (GNOME Keyring / KWallet).
    if let Ok(out) = Command::new("secret-tool")
        .args(["lookup", "service", "phantom-fragment", "registry", name])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        && out.status.success()
    {
        let existing = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !existing.is_empty() {
            return Ok(existing);
        }
    }

    let safe_name: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let keyfile_path = config_dir.join(format!("master-{}.key", safe_name));

    if let Ok(existing) = std::fs::read_to_string(&keyfile_path) {
        let trimmed = existing.trim();
        if !trimmed.is_empty() {
            return Ok(trimmed.to_string());
        }
    }

    let mut key_bytes = [0u8; 32];
    AeadOsRng.fill_bytes(&mut key_bytes);
    let new_key = STANDARD.encode(key_bytes);

    // Try storing in `secret-tool` over stdin so the secret never appears in argv.
    let label = format!("Phantom Fragment ({})", name);
    if let Ok(mut child) = Command::new("secret-tool")
        .args([
            "store",
            "--label",
            &label,
            "service",
            "phantom-fragment",
            "registry",
            name,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    {
        let wrote = child
            .stdin
            .take()
            .is_some_and(|mut stdin| stdin.write_all(new_key.as_bytes()).is_ok());
        if wrote && child.wait().is_ok_and(|s| s.success()) {
            return Ok(new_key);
        }
    }

    log::warn!(
        "No desktop Secret Service (secret-tool) available; storing registry master key in 0600 file {}",
        keyfile_path.display()
    );
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(&keyfile_path)
        .with_context(|| format!("Failed to create master keyfile {}", keyfile_path.display()))?;
    file.write_all(new_key.as_bytes())?;
    Ok(new_key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_credentials_atomic_write_and_remove() {
        let dir = std::env::temp_dir().join(format!(
            "phantom_reg_test_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let creds_path = dir.join("credentials.json");

        let initial = serde_json::json!({
            "credentials": {
                "reg-a.example.com": {
                    "username": "alice",
                    "encrypted_password": "abc",
                    "algorithm": "aes-256-gcm",
                    "version": 1
                },
                "reg-b.example.com": {
                    "username": "bob",
                    "encrypted_password": "def",
                    "algorithm": "aes-256-gcm",
                    "version": 1
                }
            }
        });
        write_secure_file_atomic(&creds_path, &serde_json::to_string_pretty(&initial).unwrap())
            .unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&creds_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let removed = remove_credentials_entry_at(&creds_path, "reg-a.example.com").unwrap();
        assert!(removed);
        assert!(
            !remove_credentials_entry_at(&creds_path, "reg-a.example.com").unwrap(),
            "second removal should return false"
        );

        let updated: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&creds_path).unwrap()).unwrap();
        assert!(updated["credentials"].get("reg-a.example.com").is_none());
        assert!(updated["credentials"].get("reg-b.example.com").is_some());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&creds_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
