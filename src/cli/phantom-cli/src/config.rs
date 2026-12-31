use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::OnceLock;

const PHANTOM_DIR: &str = ".phantom";

#[derive(Debug, Clone)]
pub struct PhantomPaths {
    base: PathBuf,
    runtime: PathBuf,
}

impl PhantomPaths {
    pub fn new() -> Self {
        let default_base = std::env::var("HOME")
            .or_else(|_| std::env::var("USERPROFILE"))
            .map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from("/root"))
            .join(PHANTOM_DIR);
        let base = crate::supervision::resolve_state_dir(&default_base);
        let runtime = crate::supervision::resolve_runtime_dir(&base.join("run"));
        Self { base, runtime }
    }

    /// Runtime directory (ephemeral state/sockets), honoring
    /// `PHANTOM_RUNTIME_DIR` -> `XDG_RUNTIME_DIR` -> `<state_dir>/run`.
    pub fn runtime_dir(&self) -> PathBuf {
        self.runtime.clone()
    }

    /// Unified on-demand supervisor Unix socket (`<runtime_dir>/supervisor.sock`).
    pub fn supervisor_socket(&self) -> PathBuf {
        self.runtime.join("supervisor.sock")
    }

    /// Advisory lock file serializing unified supervisor auto-start (`<runtime_dir>/supervisor.lock`).
    pub fn supervisor_lock(&self) -> PathBuf {
        self.runtime.join("supervisor.lock")
    }

    pub fn logs(&self) -> PathBuf {
        self.base.join("logs")
    }

    pub fn volumes(&self) -> PathBuf {
        self.base.join("volumes")
    }

    #[cfg(feature = "docker-api")]
    pub fn networks(&self) -> PathBuf {
        self.base.join("networks")
    }

    /// Unified per-fragment metadata directory (`~/.phantom/fragments/`).
    pub fn fragments(&self) -> PathBuf {
        self.base.join("fragments")
    }

    pub fn storage(&self) -> PathBuf {
        self.base.join("storage")
    }

    pub fn rootfs(&self) -> PathBuf {
        self.base.join("rootfs")
    }

    pub fn fragment_pools(&self) -> PathBuf {
        self.base.join("fragment-pools")
    }

    /// Legacy session metadata directory (`~/.phantom/sessions/`), read as a
    /// backward-compatible fallback by `FragmentStore`.
    pub fn sessions(&self) -> PathBuf {
        self.base.join("sessions")
    }

    /// Rootless Rung 2 session checkpoint bundles.
    pub fn checkpoints(&self) -> PathBuf {
        self.base.join("checkpoints")
    }

    /// Per-fragment writable layers (upper/work/merged).
    pub fn layers(&self) -> PathBuf {
        self.base.join("layers")
    }
}

impl Default for PhantomPaths {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Deserialize, Default, Clone)]
pub struct Config {
    #[serde(default)]
    pub profiles: HashMap<String, Profile>,
    #[serde(default)]
    pub security: SecurityConfig,
    /// Declarative multi-fragment services (compose-style subset in `phantom.toml`).
    #[serde(default)]
    pub services: HashMap<String, ServiceConfig>,
}

/// Declarative service definition inside `[services.<name>]` in `phantom.toml`.
#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq)]
pub struct ServiceConfig {
    pub image: String,
    #[serde(default)]
    pub command: Vec<String>,
    #[serde(default)]
    pub network: bool,
    #[serde(default)]
    pub profile: Option<String>,
    #[serde(default)]
    pub volumes: Vec<String>,
    #[serde(default)]
    pub ports: Vec<String>,
    #[serde(default)]
    pub env: HashMap<String, String>,
    #[serde(default)]
    pub healthcheck: Option<crate::healthcheck::HealthcheckConfig>,
    #[serde(default)]
    pub restart: crate::healthcheck::RestartPolicy,
    #[serde(default)]
    pub depends_on: Vec<String>,
    #[serde(default)]
    pub cap_add: Vec<String>,
}

#[derive(Debug, Deserialize, Default, Clone)]
pub struct SecurityConfig {
    pub pids_limit: Option<u32>,
    #[serde(default)]
    pub memory_limit_mb: Option<u64>,
    #[serde(default)]
    pub cpu_quota: Option<f32>,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct SeccompRuleConfig {
    pub syscall: String,
    pub action: String,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct Profile {
    pub isolation: String, // "sandbox", "hardened", "wasm"
    #[serde(default = "default_true")]
    pub network: bool,
    #[serde(default = "default_true")]
    pub file_write: bool,
    pub memory_mb: Option<usize>,
    pub cpu_count: Option<usize>,
    #[serde(default)]
    pub pids_limit: Option<u32>,
    pub cpu_affinity: Option<Vec<u32>>,
    pub numa_node: Option<u32>,
    pub seccomp_rules: Option<Vec<SeccompRuleConfig>>,
}

/// Resolved per-fragment cgroup v2 resource limits.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ResourceLimits {
    pub memory_mb: Option<u64>,
    pub cpu_count: Option<u64>,
    pub cpu_quota: Option<f32>,
    pub pids_limit: Option<u32>,
}

impl ResourceLimits {
    /// Resolve effective limits with precedence:
    /// `CLI override > phantom.toml [security] > active profile default`.
    /// Passing `Some(0)` on the CLI explicitly disables that cap (`None`).
    pub fn resolve(
        cli_memory_mb: Option<u64>,
        cli_cpus: Option<u64>,
        cli_pids_limit: Option<u32>,
        security: &SecurityConfig,
        profile: Option<&Profile>,
    ) -> Self {
        let memory_mb = match cli_memory_mb {
            Some(0) => None,
            Some(v) => Some(v),
            None => security
                .memory_limit_mb
                .or_else(|| profile.and_then(|p| p.memory_mb).map(|m| m as u64))
                .filter(|&v| v > 0),
        };
        let cpu_count = match cli_cpus {
            Some(0) => None,
            Some(v) => Some(v),
            None => profile
                .and_then(|p| p.cpu_count)
                .map(|c| c as u64)
                .filter(|&v| v > 0),
        };
        let cpu_quota = if cli_cpus.is_some() {
            None
        } else {
            security.cpu_quota.filter(|&q| q > 0.0)
        };
        let pids_limit = match cli_pids_limit {
            Some(0) => None,
            Some(v) => Some(v),
            None => security
                .pids_limit
                .or_else(|| profile.and_then(|p| p.pids_limit))
                .filter(|&v| v > 0),
        };

        Self {
            memory_mb,
            cpu_count,
            cpu_quota,
            pids_limit,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.memory_mb.is_none()
            && self.cpu_count.is_none()
            && self.cpu_quota.is_none()
            && self.pids_limit.is_none()
    }
}

fn default_true() -> bool {
    true
}

static BUILTIN_PROFILES: OnceLock<HashMap<String, Profile>> = OnceLock::new();

impl Config {
    fn built_in_defaults() -> &'static HashMap<String, Profile> {
        BUILTIN_PROFILES.get_or_init(|| {
            let mut profiles = HashMap::new();

            profiles.insert(
                "sandbox".to_string(),
                Profile {
                    isolation: "sandbox".to_string(),
                    network: true,
                    file_write: true,
                    memory_mb: Some(512),
                    cpu_count: None,
                    pids_limit: Some(256),
                    cpu_affinity: None,
                    numa_node: None,
                    seccomp_rules: None,
                },
            );

            profiles.insert(
                "hardened".to_string(),
                Profile {
                    isolation: "hardened".to_string(),
                    network: false,
                    file_write: false,
                    memory_mb: Some(256),
                    cpu_count: Some(1),
                    pids_limit: Some(64),
                    cpu_affinity: None,
                    numa_node: None,
                    seccomp_rules: None,
                },
            );

            profiles.insert(
                "wasm".to_string(),
                Profile {
                    isolation: "wasm".to_string(),
                    network: false,
                    file_write: false,
                    memory_mb: Some(256),
                    cpu_count: Some(1),
                    pids_limit: Some(64),
                    cpu_affinity: None,
                    numa_node: None,
                    seccomp_rules: None,
                },
            );

            profiles
        })
    }

    /// Load configuration with built-in defaults merged with user config
    pub fn load() -> Result<Self> {
        let mut config = Config {
            profiles: Self::built_in_defaults().clone(),
            security: SecurityConfig::default(),
            services: HashMap::new(),
        };

        if let Ok(path) = std::env::var("PHANTOM_CONFIG") {
            let user_config = Self::from_file(&PathBuf::from(path))?;
            config.merge_user_config(user_config);
            return Ok(config);
        }

        if let Ok(home) = std::env::var("HOME").or_else(|_| std::env::var("USERPROFILE")) {
            let path = PathBuf::from(home).join(".phantom").join("config.toml");
            if path.exists() {
                let user_config = Self::from_file(&path)?;
                config.merge_user_config(user_config);
                return Ok(config);
            }
        }

        let path = PathBuf::from("/etc/phantom/config.toml");
        if path.exists() {
            let user_config = Self::from_file(&path)?;
            config.merge_user_config(user_config);
            return Ok(config);
        }

        Ok(config)
    }

    /// Merge user config into built-in defaults (user config takes precedence)
    fn merge_user_config(&mut self, user_config: Config) {
        // Merge profiles (user overrides built-in)
        for (name, profile) in user_config.profiles {
            self.profiles.insert(name, profile);
        }
        // Merge security config
        if user_config.security.pids_limit.is_some() {
            self.security.pids_limit = user_config.security.pids_limit;
        }
        if user_config.security.memory_limit_mb.is_some() {
            self.security.memory_limit_mb = user_config.security.memory_limit_mb;
        }
        if user_config.security.cpu_quota.is_some() {
            self.security.cpu_quota = user_config.security.cpu_quota;
        }
        // Merge services (user overrides built-in)
        for (name, service) in user_config.services {
            self.services.insert(name, service);
        }
    }

    pub fn from_file(path: &PathBuf) -> Result<Self> {
        let content = std::fs::read_to_string(path)
            .with_context(|| format!("Failed to read config file: {}", path.display()))?;

        toml::from_str(&content)
            .with_context(|| format!("Failed to parse config file: {}", path.display()))
    }

    pub fn get_profile(&self, name: &str) -> Option<&Profile> {
        self.profiles.get(name)
    }
}

impl Profile {
    pub fn to_execution_mode(&self) -> execution_rs::ExecutionMode {
        match self.isolation.as_str() {
            "hardened" => execution_rs::ExecutionMode::Hardened,
            "wasm" => execution_rs::ExecutionMode::Wasm,
            _ => execution_rs::ExecutionMode::Sandbox,
        }
    }

    pub fn to_hardware_profile(&self) -> Option<execution_rs::HardwareProfile> {
        Some(execution_rs::HardwareProfile {
            cpu_affinity: self.cpu_affinity.clone(),
            numa_node: self.numa_node,
            cpu_count: self.cpu_count.unwrap_or(1),
            memory_mb: self.memory_mb.unwrap_or(512),
        })
    }
}

impl Config {
    /// Returns a deterministic startup order for `[services.*]` respecting
    /// `depends_on` edges, failing on missing dependencies or cycles.
    pub fn resolve_service_order(&self) -> Result<Vec<String>> {
        use std::collections::BTreeSet;

        let mut names: Vec<String> = self.services.keys().cloned().collect();
        names.sort();

        for name in &names {
            let svc = &self.services[name];
            for dep in &svc.depends_on {
                if !self.services.contains_key(dep) {
                    anyhow::bail!("service '{}' depends on unknown service '{}'", name, dep);
                }
            }
        }

        let mut visiting: BTreeSet<String> = BTreeSet::new();
        let mut visited: BTreeSet<String> = BTreeSet::new();
        let mut order: Vec<String> = Vec::with_capacity(names.len());

        fn visit(
            name: &str,
            services: &HashMap<String, ServiceConfig>,
            visiting: &mut BTreeSet<String>,
            visited: &mut BTreeSet<String>,
            order: &mut Vec<String>,
        ) -> Result<()> {
            if visited.contains(name) {
                return Ok(());
            }
            if !visiting.insert(name.to_string()) {
                anyhow::bail!("dependency cycle detected involving service '{}'", name);
            }
            let mut deps = services[name].depends_on.clone();
            deps.sort();
            for dep in deps {
                visit(&dep, services, visiting, visited, order)?;
            }
            visiting.remove(name);
            visited.insert(name.to_string());
            order.push(name.to_string());
            Ok(())
        }

        for name in &names {
            visit(
                name,
                &self.services,
                &mut visiting,
                &mut visited,
                &mut order,
            )?;
        }

        Ok(order)
    }

    /// Validates all declared services' volume specs, port forward specs, and
    /// dependency graph without starting any fragments.
    pub fn validate_services(&self, volumes_dir: &std::path::Path) -> Result<Vec<String>> {
        let order = self.resolve_service_order()?;
        let mut stack_ports: Vec<(String, network_rs::PortForwardSpec)> = Vec::new();
        for name in &order {
            let svc = &self.services[name];
            if svc.image.trim().is_empty() {
                anyhow::bail!("service '{}' must declare a non-empty image", name);
            }
            if let Some(ref profile_name) = svc.profile
                && !self.profiles.contains_key(profile_name)
            {
                anyhow::bail!(
                    "service '{}' references unknown profile '{}'",
                    name,
                    profile_name
                );
            }
            for arg in &svc.command {
                if arg.contains('\0') {
                    anyhow::bail!("service '{}' command contains a NUL byte", name);
                }
            }
            for (k, v) in &svc.env {
                if k.is_empty() || k.contains('\0') || k.contains('=') {
                    anyhow::bail!(
                        "service '{}' has invalid environment variable key '{}'",
                        name,
                        k
                    );
                }
                if v.contains('\0') {
                    anyhow::bail!(
                        "service '{}' environment variable '{}' value contains a NUL byte",
                        name,
                        k
                    );
                }
            }
            if let Some(ref hc) = svc.healthcheck {
                if crate::healthcheck::split_probe_command(&hc.test).is_none() {
                    anyhow::bail!("service '{}' has invalid healthcheck probe command", name);
                }
                if hc.interval_secs == 0 {
                    anyhow::bail!(
                        "service '{}' healthcheck interval_secs must be greater than 0",
                        name
                    );
                }
                if hc.timeout_secs == 0 {
                    anyhow::bail!(
                        "service '{}' healthcheck timeout_secs must be greater than 0",
                        name
                    );
                }
                if hc.retries == 0 {
                    anyhow::bail!(
                        "service '{}' healthcheck retries must be greater than 0",
                        name
                    );
                }
            }
            for raw in &svc.volumes {
                crate::volume_spec::parse_volume_spec(raw, volumes_dir).with_context(|| {
                    format!("service '{}' has invalid volume spec '{}'", name, raw)
                })?;
            }
            capabilities_rs::cap_spec::parse_cap_list(&svc.cap_add)
                .map_err(|e| anyhow::anyhow!("service '{}' has invalid cap_add: {}", name, e))?;
            if !svc.ports.is_empty() {
                if !svc.network {
                    anyhow::bail!(
                        "service '{}' publishes port '{}' but network = false",
                        name,
                        svc.ports[0]
                    );
                }
                let parsed = network_rs::parse_port_specs(&svc.ports).map_err(|e| {
                    anyhow::anyhow!("service '{}' has invalid port spec: {}", name, e)
                })?;
                for spec in parsed {
                    let mut candidate: Vec<network_rs::PortForwardSpec> =
                        stack_ports.iter().map(|(_, s)| s.clone()).collect();
                    candidate.push(spec.clone());
                    if let Err(e) = network_rs::validate_port_specs(&candidate) {
                        anyhow::bail!(
                            "service '{}' has conflicting host port binding across stack: {}",
                            name,
                            e
                        );
                    }
                    stack_ports.push((name.clone(), spec));
                }
            }
        }
        Ok(order)
    }
}

#[cfg(test)]
mod compose_tests {
    use super::*;

    #[test]
    fn parse_and_order_services() {
        let toml_src = r#"
[services.web]
image = "nginx:alpine"
network = true
ports = ["8080:80/tcp"]
depends_on = ["api"]
restart = "on-failure"

[services.api]
image = "python:3.12-alpine"
network = true
volumes = ["app_data:/data:rw"]
depends_on = ["db"]
restart = "always"

[services.api.healthcheck]
test = ["true"]
interval_secs = 15
timeout_secs = 3
retries = 2

[services.db]
image = "postgres:16-alpine"
volumes = ["pg_data:/var/lib/postgresql/data"]
"#;
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(tmp.path().join("pg_data")).unwrap();
        std::fs::create_dir_all(tmp.path().join("app_data")).unwrap();
        let cfg: Config = toml::from_str(toml_src).unwrap();
        let order = cfg.validate_services(tmp.path()).unwrap();
        assert_eq!(order, vec!["db", "api", "web"]);
        assert_eq!(
            cfg.services["api"].restart,
            crate::healthcheck::RestartPolicy::Always
        );
        assert_eq!(
            cfg.services["web"].restart,
            crate::healthcheck::RestartPolicy::OnFailure
        );
    }

    #[test]
    fn rejects_cycle_and_missing_dep() {
        let cycle_toml = r#"
[services.a]
image = "alpine"
depends_on = ["b"]
[services.b]
image = "alpine"
depends_on = ["a"]
"#;
        let cfg: Config = toml::from_str(cycle_toml).unwrap();
        assert!(cfg.resolve_service_order().is_err());

        let missing_toml = r#"
[services.a]
image = "alpine"
depends_on = ["ghost"]
"#;
        let cfg: Config = toml::from_str(missing_toml).unwrap();
        assert!(cfg.resolve_service_order().is_err());
    }

    #[test]
    fn validates_and_rejects_service_cap_add() {
        let tmp = tempfile::tempdir().unwrap();

        let valid_toml = r#"
[services.web]
image = "nginx:alpine"
cap_add = ["net_bind_service", "CAP_CHOWN"]
"#;
        let cfg: Config = toml::from_str(valid_toml).unwrap();
        assert!(cfg.validate_services(tmp.path()).is_ok());

        for bad in ["SYS_ADMIN", "ALL", "CAP_NOT_REAL", "CAP_BPF", ""] {
            let bad_toml = format!(
                r#"
[services.web]
image = "nginx:alpine"
cap_add = ["{bad}"]
"#
            );
            let cfg: Config = toml::from_str(&bad_toml).unwrap();
            let err = cfg.validate_services(tmp.path()).unwrap_err();
            assert!(
                err.to_string().contains("invalid cap_add"),
                "unexpected error for {bad}: {err}"
            );
        }
    }

    #[test]
    fn validates_cross_service_port_collisions() {
        let tmp = tempfile::tempdir().unwrap();

        // Distinct ports and distinct protocols on same port are allowed.
        let valid_toml = r#"
[services.web]
image = "nginx:alpine"
network = true
ports = ["8080:80/tcp", "8080:80/udp"]

[services.api]
image = "python:3.12-alpine"
network = true
ports = ["8081:8000/tcp"]
"#;
        let cfg: Config = toml::from_str(valid_toml).unwrap();
        assert!(cfg.validate_services(tmp.path()).is_ok());

        // Exact cross-service host port collision fails closed.
        let dup_toml = r#"
[services.web]
image = "nginx:alpine"
network = true
ports = ["8080:80/tcp"]

[services.api]
image = "python:3.12-alpine"
network = true
ports = ["127.0.0.1:8080:8000/tcp"]
"#;
        let cfg: Config = toml::from_str(dup_toml).unwrap();
        let err = cfg.validate_services(tmp.path()).unwrap_err();
        assert!(
            err.to_string().contains("conflicting host port binding"),
            "unexpected error: {err}"
        );

        // Wildcard cross-service collision (0.0.0.0 vs 127.0.0.1) fails closed.
        let wildcard_toml = r#"
[services.web]
image = "nginx:alpine"
network = true
ports = ["0.0.0.0:9090:80/tcp"]

[services.api]
image = "python:3.12-alpine"
network = true
ports = ["127.0.0.1:9090:9000/tcp"]
"#;
        let cfg: Config = toml::from_str(wildcard_toml).unwrap();
        let err = cfg.validate_services(tmp.path()).unwrap_err();
        assert!(
            err.to_string().contains("conflicting host port binding"),
            "unexpected error: {err}"
        );

        // Publishing ports with network = false fails closed.
        let nonet_toml = r#"
[services.web]
image = "nginx:alpine"
network = false
ports = ["8080:80/tcp"]
"#;
        let cfg: Config = toml::from_str(nonet_toml).unwrap();
        let err = cfg.validate_services(tmp.path()).unwrap_err();
        assert!(
            err.to_string().contains("network = false"),
            "unexpected error: {err}"
        );
    }
}

#[cfg(test)]
mod resource_limit_tests {
    use super::*;

    #[test]
    fn resolves_profile_defaults_config_and_cli_overrides() {
        let cfg = Config::load().unwrap();
        let sandbox = cfg.get_profile("sandbox");
        let hardened = cfg.get_profile("hardened");
        let empty_sec = SecurityConfig::default();

        // Profile defaults apply out of the box.
        let def_sb = ResourceLimits::resolve(None, None, None, &empty_sec, sandbox);
        assert_eq!(def_sb.memory_mb, Some(512));
        assert_eq!(def_sb.pids_limit, Some(256));
        assert_eq!(def_sb.cpu_count, None);

        let def_hd = ResourceLimits::resolve(None, None, None, &empty_sec, hardened);
        assert_eq!(def_hd.memory_mb, Some(256));
        assert_eq!(def_hd.cpu_count, Some(1));
        assert_eq!(def_hd.pids_limit, Some(64));

        // [security] overrides profile defaults; CLI overrides both.
        let sec = SecurityConfig {
            pids_limit: Some(128),
            memory_limit_mb: Some(1024),
            cpu_quota: Some(1.5),
        };
        let from_sec = ResourceLimits::resolve(None, None, None, &sec, hardened);
        assert_eq!(from_sec.memory_mb, Some(1024));
        assert_eq!(from_sec.pids_limit, Some(128));
        assert_eq!(from_sec.cpu_quota, Some(1.5));

        let from_cli = ResourceLimits::resolve(Some(2048), Some(2), Some(512), &sec, hardened);
        assert_eq!(from_cli.memory_mb, Some(2048));
        assert_eq!(from_cli.cpu_count, Some(2));
        assert_eq!(from_cli.cpu_quota, None);
        assert_eq!(from_cli.pids_limit, Some(512));

        // Explicit 0 on CLI disables caps.
        let uncapped = ResourceLimits::resolve(Some(0), Some(0), Some(0), &sec, hardened);
        assert!(uncapped.is_empty());
    }
}
