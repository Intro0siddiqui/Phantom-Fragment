//! Image types and structures

use core::fmt;
use serde::{Deserialize, Serialize};

/// Parsed image reference
#[derive(Debug, Clone)]
pub struct ImageReference {
    /// Registry (e.g., "docker.io", "ghcr.io")
    pub registry: String,

    /// Repository (e.g., "library/ubuntu", "user/app")
    pub repository: String,

    /// Tag (e.g., "latest", "22.04")
    pub tag: String,

    /// Digest (optional, e.g., "sha256:...")
    pub digest: Option<String>,
}

impl fmt::Display for ImageReference {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}:{}", self.registry, self.repository, self.tag)
    }
}

impl ImageReference {
    /// Parse an image reference string
    ///
    /// Examples:
    /// - "ubuntu:22.04" -> docker.io/library/ubuntu:22.04
    /// - "ghcr.io/user/app:latest" -> ghcr.io/user/app:latest
    /// - "myregistry.com:5000/app:v1" -> myregistry.com:5000/app:v1
    pub fn parse(s: &str) -> Result<Self, String> {
        let (name_part, digest) = if let Some((name, d)) = s.split_once('@') {
            if d.is_empty() || !d.contains(':') || d.chars().any(char::is_whitespace) {
                return Err(format!("Invalid digest in image reference: {:?}", s));
            }
            (name, Some(d.to_string()))
        } else {
            (s, None)
        };

        if name_part.is_empty() {
            return Err("Empty repository".to_string());
        }

        let parts: Vec<&str> = name_part.split('/').collect();

        let (registry, repo_start) =
            if parts.len() > 1 && (parts[0].contains('.') || parts[0].contains(':')) {
                // Has explicit registry
                (parts[0].to_string(), 1)
            } else {
                // Default to Docker Hub
                ("docker.io".to_string(), 0)
            };

        let repo_parts = &parts[repo_start..];
        let repo_with_tag = if repo_parts.is_empty() {
            return Err("Empty repository".to_string());
        } else {
            repo_parts.join("/")
        };

        let (repository, tag) = if let Some(colon_pos) = repo_with_tag.rfind(':') {
            let repo = &repo_with_tag[..colon_pos];
            let tag = &repo_with_tag[colon_pos + 1..];
            if repo.is_empty() {
                return Err("Empty repository".to_string());
            }
            if tag.is_empty() {
                return Err("Empty tag".to_string());
            }
            (repo.to_string(), tag.to_string())
        } else {
            if repo_with_tag.is_empty() {
                return Err("Empty repository".to_string());
            }
            (repo_with_tag, "latest".to_string())
        };

        // Add "library/" for official Docker Hub images
        let repository = if registry == "docker.io" && !repository.contains('/') {
            format!("library/{}", repository)
        } else {
            repository
        };

        Ok(ImageReference {
            registry,
            repository,
            tag,
            digest,
        })
    }

    /// Get registry URL
    pub fn registry_url(&self) -> String {
        if self.registry == "docker.io" {
            "https://registry-1.docker.io".to_string()
        } else if self.registry == "ghcr.io" {
            "https://ghcr.io".to_string()
        } else if self.registry == "quay.io" {
            "https://quay.io".to_string()
        } else {
            format!("https://{}", self.registry)
        }
    }
}

use std::collections::BTreeMap;

/// Normalized OCI image runtime configuration extracted from the config blob.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageRuntimeConfig {
    /// Default entrypoint executable and fixed arguments
    #[serde(default)]
    pub entrypoint: Option<Vec<String>>,

    /// Default command arguments
    #[serde(default)]
    pub cmd: Option<Vec<String>>,

    /// Environment variables in `KEY=VALUE` format
    #[serde(default)]
    pub env: Vec<String>,

    /// Default working directory inside the container
    #[serde(default)]
    pub working_dir: Option<String>,

    /// Default user (`user[:group]` or `uid[:gid]`)
    #[serde(default)]
    pub user: Option<String>,

    /// Exposed ports (e.g., `"80/tcp"`)
    #[serde(default)]
    pub exposed_ports: Vec<String>,
}

/// Outer OCI image config blob (`application/vnd.oci.image.config.v1+json`).
#[derive(Debug, Clone, Default, Deserialize)]
pub struct OciConfigBlob {
    #[serde(default)]
    pub config: Option<RawOciContainerConfig>,
}

/// Inner `config` object inside an OCI image config blob (PascalCase keys).
#[derive(Debug, Clone, Default, Deserialize)]
pub struct RawOciContainerConfig {
    #[serde(rename = "Entrypoint", default)]
    pub entrypoint: Option<Vec<String>>,

    #[serde(rename = "Cmd", default)]
    pub cmd: Option<Vec<String>>,

    #[serde(rename = "Env", default)]
    pub env: Option<Vec<String>>,

    #[serde(rename = "WorkingDir", default)]
    pub working_dir: Option<String>,

    #[serde(rename = "User", default)]
    pub user: Option<String>,

    #[serde(rename = "ExposedPorts", default)]
    pub exposed_ports: Option<BTreeMap<String, serde_json::Value>>,
}

impl From<RawOciContainerConfig> for ImageRuntimeConfig {
    fn from(raw: RawOciContainerConfig) -> Self {
        let working_dir = raw.working_dir.filter(|s| !s.is_empty());
        let user = raw.user.filter(|s| !s.is_empty());
        let exposed_ports = raw
            .exposed_ports
            .map(|m| m.into_keys().collect())
            .unwrap_or_default();

        Self {
            entrypoint: raw.entrypoint,
            cmd: raw.cmd,
            env: raw.env.unwrap_or_default(),
            working_dir,
            user,
            exposed_ports,
        }
    }
}

/// Information about a pulled image
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImageInfo {
    /// Image reference
    pub reference: String,

    /// Digest
    pub digest: String,

    /// Size in bytes
    pub size: u64,

    /// Layers
    pub layers: Vec<LayerInfo>,

    /// Path to extracted rootfs
    pub rootfs_path: String,

    /// Parsed OCI image runtime configuration, if present in the config blob
    #[serde(default)]
    pub config: Option<ImageRuntimeConfig>,
}

/// Layer information
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LayerInfo {
    /// Layer digest
    pub digest: String,

    /// Size in bytes
    pub size: u64,

    /// Media type
    pub media_type: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_simple() {
        let ref_ = ImageReference::parse("ubuntu:22.04").unwrap();
        assert_eq!(ref_.registry, "docker.io");
        assert_eq!(ref_.repository, "library/ubuntu");
        assert_eq!(ref_.tag, "22.04");
    }

    #[test]
    fn test_parse_ghcr() {
        let ref_ = ImageReference::parse("ghcr.io/user/app:latest").unwrap();
        assert_eq!(ref_.registry, "ghcr.io");
        assert_eq!(ref_.repository, "user/app");
        assert_eq!(ref_.tag, "latest");
    }

    #[test]
    fn test_parse_default_tag() {
        let ref_ = ImageReference::parse("nginx").unwrap();
        assert_eq!(ref_.registry, "docker.io");
        assert_eq!(ref_.repository, "library/nginx");
        assert_eq!(ref_.tag, "latest");
    }

    #[test]
    fn test_parse_oci_config_blob() {
        let json = r#"{
            "architecture": "amd64",
            "os": "linux",
            "config": {
                "User": "1000:1000",
                "ExposedPorts": {
                    "80/tcp": {},
                    "443/tcp": {}
                },
                "Env": ["PATH=/usr/bin", "FOO=bar"],
                "Entrypoint": ["/bin/app"],
                "Cmd": ["--serve"],
                "WorkingDir": "/app"
            }
        }"#;

        let blob: OciConfigBlob = serde_json::from_str(json).unwrap();
        let cfg: ImageRuntimeConfig = blob.config.unwrap().into();
        assert_eq!(cfg.entrypoint, Some(vec!["/bin/app".to_string()]));
        assert_eq!(cfg.cmd, Some(vec!["--serve".to_string()]));
        assert_eq!(cfg.env, vec!["PATH=/usr/bin", "FOO=bar"]);
        assert_eq!(cfg.working_dir.as_deref(), Some("/app"));
        assert_eq!(cfg.user.as_deref(), Some("1000:1000"));
        assert_eq!(cfg.exposed_ports, vec!["443/tcp", "80/tcp"]);
    }

    #[test]
    fn test_parse_oci_config_blob_empty_fields() {
        let json = r#"{"config": {"User": "", "WorkingDir": ""}}"#;
        let blob: OciConfigBlob = serde_json::from_str(json).unwrap();
        let cfg: ImageRuntimeConfig = blob.config.unwrap().into();
        assert_eq!(cfg.user, None);
        assert_eq!(cfg.working_dir, None);
        assert!(cfg.env.is_empty());
        assert!(cfg.exposed_ports.is_empty());
    }

    #[test]
    fn test_parse_with_digest() {
        let digest = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let ref_ = ImageReference::parse(&format!("alpine@{digest}")).unwrap();
        assert_eq!(ref_.registry, "docker.io");
        assert_eq!(ref_.repository, "library/alpine");
        assert_eq!(ref_.tag, "latest");
        assert_eq!(ref_.digest.as_deref(), Some(digest));

        let ref_tagged =
            ImageReference::parse(&format!("ghcr.io/org/app:v1.2@{digest}")).unwrap();
        assert_eq!(ref_tagged.registry, "ghcr.io");
        assert_eq!(ref_tagged.repository, "org/app");
        assert_eq!(ref_tagged.tag, "v1.2");
        assert_eq!(ref_tagged.digest.as_deref(), Some(digest));
    }

    #[test]
    fn test_parse_rejects_empty_tag_or_repo() {
        for bad in [
            "",
            ":latest",
            "alpine:",
            "ghcr.io/",
            "ghcr.io/user/app:",
            "alpine@",
            "@sha256:abc",
        ] {
            assert!(
                ImageReference::parse(bad).is_err(),
                "expected ImageReference::parse({bad:?}) to fail"
            );
        }
    }
}
