//! Registry client for pulling images from OCI registries

use crate::types::{ImageInfo, ImageRuntimeConfig, LayerInfo, OciConfigBlob};
use crate::{AuthConfig, CredentialHelper, ImageManifest, ImageReference, RegistryError, Result};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// Safety margin (seconds) subtracted from a cached token's lifetime: a
/// cached token is only reused if it remains valid beyond this margin.
const TOKEN_CACHE_MARGIN_SECS: u64 = 30;
/// Token lifetime assumed when the registry response omits `expires_in`.
const TOKEN_DEFAULT_EXPIRES_IN_SECS: u64 = 300;
/// Tokens with `expires_in` at or below this are not cached (too short-lived
/// to be worth persisting given the safety margin above).
const TOKEN_MIN_CACHEABLE_EXPIRES_IN_SECS: u64 = 60;

/// Token endpoint response (shared by the known-registry and custom paths).
#[derive(Debug, Deserialize)]
struct TokenResponse {
    token: Option<String>,
    access_token: Option<String>,
    expires_in: Option<u64>,
}

/// On-disk cached bearer token (`<cache_dir>/tokens/<key>.json`).
#[derive(Debug, Serialize, Deserialize)]
struct CachedToken {
    token: String,
    expires_at_unix: u64,
}

/// Current time as seconds since the Unix epoch (0 if unavailable).
fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Cache key for a (registry, service, scope) triple.
///
/// The scope contains slashes/colons from user-controlled image refs, so it
/// must never be used raw as a filename. Hashing the key material yields a
/// fixed-size hex string, which is always a safe single path component.
fn token_cache_key(registry: &str, service: &str, scope: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(format!("{registry}|{service}|{scope}").as_bytes());
    format!("{:x}", hasher.finalize())
}

/// Path of the cache file for a (registry, service, scope) triple.
fn token_cache_path(cache_dir: &Path, registry: &str, service: &str, scope: &str) -> PathBuf {
    cache_dir.join("tokens").join(format!(
        "{}.json",
        token_cache_key(registry, service, scope)
    ))
}

/// A cached token is reusable only if it outlives the safety margin.
fn token_is_valid(expires_at_unix: u64, now_unix: u64) -> bool {
    expires_at_unix > now_unix.saturating_add(TOKEN_CACHE_MARGIN_SECS)
}

/// Expiry instant for a freshly fetched token, or `None` if the token is too
/// short-lived to cache. Absent `expires_in` defaults to 300s.
fn cacheable_expires_at(expires_in: Option<u64>, now_unix: u64) -> Option<u64> {
    let expires_in = expires_in.unwrap_or(TOKEN_DEFAULT_EXPIRES_IN_SECS);
    if expires_in <= TOKEN_MIN_CACHEABLE_EXPIRES_IN_SECS {
        None
    } else {
        Some(now_unix.saturating_add(expires_in))
    }
}

/// Look up a cached token. Any failure (missing/corrupt/expired file) is a
/// miss; this never returns an error so callers fall through to the network.
fn cached_token(
    cache_dir: &Path,
    registry: &str,
    service: &str,
    scope: &str,
    now_unix: u64,
) -> Option<String> {
    let path = token_cache_path(cache_dir, registry, service, scope);
    let content = match std::fs::read_to_string(&path) {
        Ok(content) => content,
        Err(e) => {
            log::debug!("Token cache miss for {registry} {scope}: {e}");
            return None;
        }
    };

    match serde_json::from_str::<CachedToken>(&content) {
        Ok(cached)
            if !cached.token.is_empty() && token_is_valid(cached.expires_at_unix, now_unix) =>
        {
            Some(cached.token)
        }
        Ok(_) => {
            log::debug!("Token cache expired for {registry} {scope}");
            None
        }
        Err(e) => {
            log::debug!("Token cache corrupt for {registry} {scope}: {e}");
            let _ = std::fs::remove_file(&path);
            None
        }
    }
}

/// Best-effort store of a freshly fetched token. Failures are logged and
/// swallowed: a cache write must never fail a pull. Written atomically via a
/// temp file in the same directory followed by a rename.
fn store_cached_token(
    cache_dir: &Path,
    registry: &str,
    service: &str,
    scope: &str,
    token: &str,
    expires_in: Option<u64>,
    now_unix: u64,
) {
    if token.is_empty() {
        return;
    }
    let Some(expires_at_unix) = cacheable_expires_at(expires_in, now_unix) else {
        log::debug!("Token for {registry} {scope} too short-lived to cache");
        return;
    };

    let dir = cache_dir.join("tokens");
    if let Err(e) = std::fs::create_dir_all(&dir) {
        log::warn!("Token cache: cannot create {}: {e}", dir.display());
        return;
    }

    let key = token_cache_key(registry, service, scope);
    let path = dir.join(format!("{key}.json"));
    let nonce: u64 = rand::random();
    let tmp_path = dir.join(format!(".{key}.tmp-{}-{nonce:016x}", std::process::id()));

    let cached = CachedToken {
        token: token.to_string(),
        expires_at_unix,
    };
    let json = match serde_json::to_string(&cached) {
        Ok(json) => json,
        Err(e) => {
            log::warn!("Token cache: cannot serialize token for {registry}: {e}");
            return;
        }
    };

    let write_res = (|| -> std::io::Result<()> {
        use std::io::Write;
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp_path)?;
        file.write_all(json.as_bytes())?;
        file.flush()
    })();

    if let Err(e) = write_res {
        log::warn!("Token cache: cannot write temp file for {registry}: {e}");
        let _ = std::fs::remove_file(&tmp_path);
        return;
    }
    if let Err(e) = std::fs::rename(&tmp_path, &path) {
        log::warn!("Token cache: cannot store token for {registry}: {e}");
        let _ = std::fs::remove_file(&tmp_path);
    }
}

/// Format an `Authorization` header value from a registry token.
///
/// Omits the header when `token` is empty; preserves values that already
/// include a `Basic ` or `Bearer ` scheme prefix.
fn auth_header_value(token: &str) -> Option<String> {
    if token.is_empty() {
        None
    } else if token.starts_with("Basic ") || token.starts_with("Bearer ") {
        Some(token.to_string())
    } else {
        Some(format!("Bearer {}", token))
    }
}

/// Validate a `sha256:<64 hex chars>` digest string and return the hex portion.
fn validate_sha256_digest(digest: &str) -> Result<&str> {
    let hex = digest.strip_prefix("sha256:").ok_or_else(|| {
        RegistryError::InvalidManifest(format!(
            "Unsupported or missing sha256 prefix in digest: {digest:?}"
        ))
    })?;
    if hex.len() != 64 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(RegistryError::InvalidManifest(format!(
            "Invalid sha256 digest hex: {digest:?}"
        )));
    }
    Ok(hex)
}

/// Verify that `bytes` match `expected_digest` (strict `sha256:<64 hex>` format,
/// case-insensitive hex comparison).
fn verify_sha256_digest(label: &str, expected_digest: &str, bytes: &[u8]) -> Result<()> {
    let expected_hex = validate_sha256_digest(expected_digest)?;
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let actual_hex = format!("{:x}", hasher.finalize());
    if !actual_hex.eq_ignore_ascii_case(expected_hex) {
        return Err(RegistryError::InvalidManifest(format!(
            "{label} digest mismatch: expected {}, got {}",
            expected_hex, actual_hex
        )));
    }
    Ok(())
}

/// OCI Registry Client
pub struct RegistryClient {
    client: Client,
    auth_helper: CredentialHelper,
    cache_dir: PathBuf,
}

impl RegistryClient {
    /// Create a new registry client
    pub fn new(cache_dir: PathBuf) -> Result<Self> {
        let client = Client::builder()
            .user_agent("phantom-fragment/0.1.0")
            .build()
            .map_err(|e| RegistryError::Other(format!("Failed to create HTTP client: {}", e)))?;

        Ok(Self {
            client,
            auth_helper: CredentialHelper::new(),
            cache_dir,
        })
    }

    /// Pull an image from a registry
    pub async fn pull(&self, image_ref: &str) -> Result<ImageInfo> {
        let reference = ImageReference::parse(image_ref).map_err(RegistryError::Other)?;

        log::info!("Pulling image: {}", reference);
        log::info!("Registry: {}", reference.registry);

        // Get authentication
        let auth = self.get_auth(&reference)?;

        // Get authentication token from registry
        let token = self.authenticate(&reference, &auth).await?;

        // Fetch manifest
        let manifest = self.fetch_manifest(&reference, &token).await?;

        log::info!("Manifest received: {} layers", manifest.layers.len());

        // Download layers
        let layers = self.download_layers(&reference, &manifest, &token).await?;

        // Fetch OCI image config blob (contains Entrypoint, Cmd, Env, User, WorkingDir, ExposedPorts)
        let config = self.fetch_config(&reference, &manifest, &token).await?;

        Ok(ImageInfo {
            reference: reference.to_string(),
            digest: manifest.config.digest.clone(),
            size: manifest.total_size(),
            layers,
            rootfs_path: self.cache_dir.join("rootfs").to_string_lossy().into_owned(),
            config,
        })
    }

    /// Get authentication for a registry
    fn get_auth(&self, reference: &ImageReference) -> Result<AuthConfig> {
        // Try credential helper first
        match self.auth_helper.get_credentials(&reference.registry) {
            Ok(auth) => {
                if auth.username.is_some() || auth.token.is_some() {
                    log::debug!("Using credentials from helper for {}", reference.registry);
                    return Ok(auth);
                }
            }
            Err(e) => {
                log::debug!("Credential helper failed: {}", e);
            }
        }

        // Fall back to anonymous
        log::debug!("Using anonymous access for {}", reference.registry);
        Ok(AuthConfig::anonymous())
    }

    /// Authenticate with registry and get token
    async fn authenticate(&self, reference: &ImageReference, auth: &AuthConfig) -> Result<String> {
        let scope = format!("repository:{}:pull", reference.repository);

        // Different registries have different auth endpoints
        let (auth_url, service) = match reference.registry.as_str() {
            "docker.io" => ("https://auth.docker.io/token", "registry.docker.io"),
            "ghcr.io" => ("https://ghcr.io/token", "ghcr.io"),
            "quay.io" => ("https://quay.io/v2/auth", "quay.io"),
            _ => {
                // Custom registry - try standard token endpoint
                let url = format!("{}/v2/token", reference.registry_url());
                return self.authenticate_custom(&url, reference, auth).await;
            }
        };

        // Reuse a disk-cached token if still valid: the token endpoint is
        // often the slowest part of a pull (first-TLS-connection delays),
        // and bearer tokens remain valid for minutes.
        if let Some(token) = cached_token(
            &self.cache_dir,
            &reference.registry,
            service,
            &scope,
            now_unix(),
        ) {
            log::debug!("Using cached registry token for {service} scope {scope}");
            return Ok(token);
        }

        let mut request = self
            .client
            .get(auth_url)
            .query(&[("service", service), ("scope", &scope)]);

        // Add auth header if we have credentials
        if let Some(basic_auth) = auth.basic_auth_header() {
            request = request.header("Authorization", basic_auth);
        }

        let response = request.send().await.map_err(RegistryError::Network)?;

        if !response.status().is_success() {
            return Err(RegistryError::AuthenticationFailed(format!(
                "Status: {}",
                response.status()
            )));
        }

        let token_resp: TokenResponse = response
            .json()
            .await
            .map_err(|e| RegistryError::Other(format!("Failed to parse token response: {}", e)))?;

        let token = token_resp
            .token
            .or(token_resp.access_token)
            .ok_or_else(|| {
                RegistryError::AuthenticationFailed("No token in response".to_string())
            })?;

        // Best-effort: cache for reuse by later pulls within validity.
        store_cached_token(
            &self.cache_dir,
            &reference.registry,
            service,
            &scope,
            &token,
            token_resp.expires_in,
            now_unix(),
        );

        Ok(token)
    }

    /// Authenticate with custom registry
    async fn authenticate_custom(
        &self,
        url: &str,
        reference: &ImageReference,
        auth: &AuthConfig,
    ) -> Result<String> {
        let scope = format!("repository:{}:pull", reference.repository);

        // Reuse a disk-cached token if still valid. Custom registries have
        // no service parameter, so the token endpoint URL keys the cache.
        if let Some(token) = cached_token(&self.cache_dir, url, "", &scope, now_unix()) {
            log::debug!("Using cached registry token for {url} scope {scope}");
            return Ok(token);
        }

        // Try token endpoint first
        let result = self
            .client
            .get(url)
            .query(&[("scope", &scope)])
            .send()
            .await;

        match result {
            Ok(response) if response.status().is_success() => {
                if let Ok(token_resp) = response.json::<TokenResponse>().await
                    && let Some(token) = token_resp.token.or(token_resp.access_token)
                {
                    store_cached_token(
                        &self.cache_dir,
                        url,
                        "",
                        &scope,
                        &token,
                        token_resp.expires_in,
                        now_unix(),
                    );
                    return Ok(token);
                }
            }
            _ => {}
        }

        // Fall back to using provided credentials directly
        if let Some(token) = auth.token.clone() {
            Ok(token)
        } else if auth.username.is_some() {
            // Use basic auth header as token
            Ok(auth.basic_auth_header().unwrap_or_default())
        } else {
            // No authentication
            Ok(String::new())
        }
    }

    /// Fetch image manifest
    async fn fetch_manifest(
        &self,
        reference: &ImageReference,
        token: &str,
    ) -> Result<ImageManifest> {
        let url = format!(
            "{}/v2/{}/manifests/{}",
            reference.registry_url(),
            reference.repository,
            reference.tag
        );

        let mut request = self
            .client
            .get(&url)
            .header("Accept", "application/vnd.oci.image.manifest.v1+json")
            .header(
                "Accept",
                "application/vnd.docker.distribution.manifest.v2+json",
            )
            .header("Accept", "application/vnd.oci.image.index.v1+json")
            .header(
                "Accept",
                "application/vnd.docker.distribution.manifest.list.v2+json",
            );
        if let Some(auth_val) = auth_header_value(token) {
            request = request.header("Authorization", auth_val);
        }

        let response = request.send().await.map_err(RegistryError::Network)?;

        if !response.status().is_success() {
            return Err(RegistryError::Other(format!(
                "Failed to fetch manifest: {}",
                response.status()
            )));
        }

        let content_type = response
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string()) // Clone the string!
            .unwrap_or_default();

        let bytes = response.bytes().await.map_err(RegistryError::Network)?;

        // Check if this is a manifest list
        if content_type.contains("manifest.list") || content_type.contains("image.index") {
            log::info!("Received manifest list, selecting platform...");

            use crate::manifest::ManifestList;
            let manifest_list = ManifestList::from_bytes(&bytes)
                .map_err(|e| RegistryError::InvalidManifest(e.to_string()))?;

            // Find linux/amd64 manifest
            let platform_manifest = manifest_list
                .find_platform("linux", "amd64")
                .ok_or_else(|| RegistryError::Other("No linux/amd64 manifest found".to_string()))?;

            log::info!("Fetching platform manifest: {}", platform_manifest.digest);

            // Fetch the actual platform-specific manifest
            let platform_url = format!(
                "{}/v2/{}/manifests/{}",
                reference.registry_url(),
                reference.repository,
                platform_manifest.digest
            );

            let mut platform_request = self
                .client
                .get(&platform_url)
                .header("Accept", "application/vnd.oci.image.manifest.v1+json")
                .header(
                    "Accept",
                    "application/vnd.docker.distribution.manifest.v2+json",
                );
            if let Some(auth_val) = auth_header_value(token) {
                platform_request = platform_request.header("Authorization", auth_val);
            }

            let platform_response = platform_request
                .send()
                .await
                .map_err(RegistryError::Network)?;

            if !platform_response.status().is_success() {
                return Err(RegistryError::Other(format!(
                    "Failed to fetch platform manifest: {}",
                    platform_response.status()
                )));
            }

            let platform_bytes = platform_response
                .bytes()
                .await
                .map_err(RegistryError::Network)?;

            verify_sha256_digest(
                "Platform manifest",
                &platform_manifest.digest,
                &platform_bytes,
            )?;

            ImageManifest::from_bytes(&platform_bytes)
                .map_err(|e| RegistryError::InvalidManifest(e.to_string()))
        } else {
            // Single manifest
            ImageManifest::from_bytes(&bytes)
                .map_err(|e| RegistryError::InvalidManifest(e.to_string()))
        }
    }

    /// Download all layers
    async fn download_layers(
        &self,
        reference: &ImageReference,
        manifest: &ImageManifest,
        token: &str,
    ) -> Result<Vec<LayerInfo>> {
        use crate::downloader::{DownloadTask, Downloader, DownloaderConfig};

        let config = DownloaderConfig {
            max_concurrent: 3,
            cache_dir: self.cache_dir.join("blobs"),
        };

        let downloader = Downloader::new(self.client.clone(), config);
        let mut tasks = Vec::new();

        for layer in &manifest.layers {
            let url = format!(
                "{}/v2/{}/blobs/{}",
                reference.registry_url(),
                reference.repository,
                layer.digest
            );

            tasks.push(DownloadTask {
                url,
                digest: layer.digest.clone(),
                size: layer.size,
                token: token.to_string(),
            });
        }

        log::info!("Starting parallel download of {} layers...", tasks.len());
        let _paths = downloader.download_layers(tasks).await?;

        // Return layer info
        let mut layers = Vec::new();
        for layer_desc in manifest.layers.iter() {
            layers.push(LayerInfo {
                digest: layer_desc.digest.clone(),
                size: layer_desc.size,
                media_type: layer_desc.media_type.clone(),
            });
        }

        Ok(layers)
    }

    /// Fetch and parse the OCI image config blob referenced by the manifest.
    async fn fetch_config(
        &self,
        reference: &ImageReference,
        manifest: &ImageManifest,
        token: &str,
    ) -> Result<Option<ImageRuntimeConfig>> {
        let digest = manifest.config.digest.trim();
        if digest.is_empty() {
            return Err(RegistryError::InvalidManifest(
                "Manifest config digest is empty".to_string(),
            ));
        }

        let url = format!(
            "{}/v2/{}/blobs/{}",
            reference.registry_url(),
            reference.repository,
            digest
        );

        let mut request = self.client.get(&url);
        if let Some(auth_val) = auth_header_value(token) {
            request = request.header("Authorization", auth_val);
        }

        let response = request.send().await.map_err(RegistryError::Network)?;
        if !response.status().is_success() {
            return Err(RegistryError::Other(format!(
                "Failed to fetch image config blob {}: {}",
                digest,
                response.status()
            )));
        }

        let bytes = response.bytes().await.map_err(RegistryError::Network)?;

        verify_sha256_digest("Image config", digest, &bytes)?;

        let blob: OciConfigBlob = serde_json::from_slice(&bytes).map_err(|e| {
            RegistryError::InvalidManifest(format!("Failed to parse image config blob: {}", e))
        })?;

        Ok(blob.config.map(ImageRuntimeConfig::from))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_docker_hub() {
        let ref_ = ImageReference::parse("ubuntu:22.04").unwrap();
        assert_eq!(ref_.registry, "docker.io");
        assert_eq!(ref_.registry_url(), "https://registry-1.docker.io");
    }

    #[test]
    fn test_parse_ghcr() {
        let ref_ = ImageReference::parse("ghcr.io/user/app:latest").unwrap();
        assert_eq!(ref_.registry, "ghcr.io");
        assert_eq!(ref_.registry_url(), "https://ghcr.io");
    }

    #[test]
    fn test_parse_quay() {
        let ref_ = ImageReference::parse("quay.io/org/image:v1").unwrap();
        assert_eq!(ref_.registry, "quay.io");
        assert_eq!(ref_.registry_url(), "https://quay.io");
    }

    #[test]
    fn test_parse_custom_registry() {
        let ref_ = ImageReference::parse("myregistry.com:5000/app:latest").unwrap();
        assert_eq!(ref_.registry, "myregistry.com:5000");
        assert_eq!(ref_.registry_url(), "https://myregistry.com:5000");
    }

    #[test]
    fn test_token_response_parses_expires_in() {
        let resp: TokenResponse =
            serde_json::from_str(r#"{"token":"abc","expires_in":300}"#).unwrap();
        assert_eq!(resp.token.as_deref(), Some("abc"));
        assert_eq!(resp.expires_in, Some(300));

        let resp: TokenResponse =
            serde_json::from_str(r#"{"access_token":"def","expires_in":600}"#).unwrap();
        assert_eq!(resp.access_token.as_deref(), Some("def"));
        assert_eq!(resp.expires_in, Some(600));

        let resp: TokenResponse = serde_json::from_str(r#"{"token":"abc"}"#).unwrap();
        assert_eq!(resp.expires_in, None);
    }

    #[test]
    fn test_token_cache_key_stable_and_scoped() {
        let key = token_cache_key(
            "docker.io",
            "registry.docker.io",
            "repository:library/alpine:pull",
        );
        assert_eq!(
            key,
            token_cache_key(
                "docker.io",
                "registry.docker.io",
                "repository:library/alpine:pull"
            )
        );
        // Different scope / registry / service must give different keys.
        assert_ne!(
            key,
            token_cache_key(
                "docker.io",
                "registry.docker.io",
                "repository:library/ubuntu:pull"
            )
        );
        assert_ne!(
            key,
            token_cache_key(
                "ghcr.io",
                "registry.docker.io",
                "repository:library/alpine:pull"
            )
        );
        assert_ne!(
            key,
            token_cache_key(
                "docker.io",
                "other-service",
                "repository:library/alpine:pull"
            )
        );
    }

    #[test]
    fn test_token_cache_filename_is_safe_hex() {
        // A hostile scope (path traversal attempt) must still yield a
        // single, safe path component: 64 lowercase hex chars + ".json".
        let cache_dir = PathBuf::from("/tmp/cache");
        let path = token_cache_path(
            &cache_dir,
            "docker.io",
            "registry.docker.io",
            "../../etc/passwd",
        );
        let file_name = path.file_name().unwrap().to_str().unwrap();
        let hex = file_name.strip_suffix(".json").unwrap();
        assert_eq!(hex.len(), 64);
        assert!(
            hex.chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        );
        assert!(!file_name.contains('/') && !file_name.contains('\\'));
        assert_eq!(path.parent().unwrap(), cache_dir.join("tokens").as_path());
    }

    #[test]
    fn test_token_expiry_with_margin() {
        let now = 1_000u64;
        assert!(token_is_valid(2_000, now));
        assert!(!token_is_valid(999, now)); // expired
        assert!(!token_is_valid(now, now)); // expires exactly now
        assert!(!token_is_valid(now + 30, now)); // within 30s margin: rejected
        assert!(token_is_valid(now + 31, now)); // just outside margin: valid
    }

    #[test]
    fn test_cacheable_expires_at() {
        let now = 1_000u64;
        // Absent expires_in defaults to 300s.
        assert_eq!(cacheable_expires_at(None, now), Some(now + 300));
        // Too short-lived to cache.
        assert_eq!(cacheable_expires_at(Some(60), now), None);
        assert_eq!(cacheable_expires_at(Some(0), now), None);
        // Just above the threshold is cacheable.
        assert_eq!(cacheable_expires_at(Some(61), now), Some(now + 61));
        assert_eq!(cacheable_expires_at(Some(300), now), Some(now + 300));
    }

    /// Unique temp cache dir per test (tests run in parallel processes/threads).
    fn temp_cache_dir(label: &str) -> PathBuf {
        static COUNTER: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        std::env::temp_dir().join(format!(
            "phantom-token-cache-test-{}-{label}-{n}",
            std::process::id()
        ))
    }

    #[test]
    fn test_token_cache_roundtrip_and_expiry() {
        let dir = temp_cache_dir("roundtrip");
        let reg = "docker.io";
        let svc = "registry.docker.io";
        let scope = "repository:library/hello-world:pull";
        let now = 1_700_000_000u64;

        // Missing file is a miss.
        assert_eq!(cached_token(&dir, reg, svc, scope, now), None);

        store_cached_token(&dir, reg, svc, scope, "tok123", Some(300), now);
        assert_eq!(
            cached_token(&dir, reg, svc, scope, now).as_deref(),
            Some("tok123")
        );
        // Still valid later within the window...
        assert_eq!(
            cached_token(&dir, reg, svc, scope, now + 60).as_deref(),
            Some("tok123")
        );
        // ...but not once expiry (plus margin) has passed.
        assert_eq!(cached_token(&dir, reg, svc, scope, now + 300), None);
        // Different scope is a different cache entry.
        assert_eq!(
            cached_token(&dir, reg, svc, "repository:library/ubuntu:pull", now),
            None
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_token_cache_corrupt_is_miss() {
        let dir = temp_cache_dir("corrupt");
        let reg = "docker.io";
        let svc = "registry.docker.io";
        let scope = "repository:library/hello-world:pull";
        let path = token_cache_path(&dir, reg, svc, scope);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, "this is not json{{{").unwrap();

        assert_eq!(cached_token(&dir, reg, svc, scope, 1_700_000_000), None);
        // Corrupt file is removed best-effort.
        assert!(!path.exists());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_token_cache_short_lived_not_stored() {
        let dir = temp_cache_dir("short");
        let reg = "docker.io";
        let svc = "registry.docker.io";
        let scope = "repository:library/hello-world:pull";
        let now = 1_700_000_000u64;

        store_cached_token(&dir, reg, svc, scope, "tok123", Some(30), now);
        assert!(!token_cache_path(&dir, reg, svc, scope).exists());
        assert_eq!(cached_token(&dir, reg, svc, scope, now), None);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_auth_header_value_formatting() {
        assert_eq!(auth_header_value(""), None);
        assert_eq!(
            auth_header_value("rawtok").as_deref(),
            Some("Bearer rawtok")
        );
        assert_eq!(
            auth_header_value("Bearer already").as_deref(),
            Some("Bearer already")
        );
        assert_eq!(
            auth_header_value("Basic dXNlcjpwYXNz").as_deref(),
            Some("Basic dXNlcjpwYXNz")
        );
    }

    #[test]
    fn test_verify_sha256_digest_strict_and_case_insensitive() {
        let data = b"hello manifest";
        let mut hasher = Sha256::new();
        hasher.update(data);
        let hex_lower = format!("{:x}", hasher.finalize());
        let hex_upper = hex_lower.to_ascii_uppercase();

        assert!(verify_sha256_digest("Test", &format!("sha256:{hex_lower}"), data).is_ok());
        assert!(verify_sha256_digest("Test", &format!("sha256:{hex_upper}"), data).is_ok());
        assert!(verify_sha256_digest("Test", &format!("sha256:{hex_lower}"), b"other").is_err());
        assert!(verify_sha256_digest("Test", "sha512:deadbeef", data).is_err());
        assert!(verify_sha256_digest("Test", "sha256:tooshort", data).is_err());
        assert!(verify_sha256_digest("Test", "notadigest", data).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn test_token_cache_file_mode_is_0600() {
        use std::os::unix::fs::PermissionsExt;

        let dir = temp_cache_dir("mode0600");
        let reg = "docker.io";
        let svc = "registry.docker.io";
        let scope = "repository:library/alpine:pull";
        let now = 1_700_000_000u64;

        store_cached_token(&dir, reg, svc, scope, "secret", Some(300), now);
        let path = token_cache_path(&dir, reg, svc, scope);
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "expected 0600, got {:o}", mode);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
