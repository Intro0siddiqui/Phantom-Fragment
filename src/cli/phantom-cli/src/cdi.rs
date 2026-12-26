//! Container Device Interface (CDI) GPU resolver with `/dev/dri` fallback.
//!
//! Reads standard CDI JSON specifications from `/etc/cdi` and `/var/run/cdi`
//! (used by NVIDIA Container Toolkit, AMD ROCm, and Intel GPU plugins) and
//! translates `containerEdits` into validated `DeviceMount`, `VolumeMount`, and
//! environment variables for the cold native sandbox.

use anyhow::{Context, Result, bail};
use serde::Deserialize;
use std::collections::HashMap;
use std::path::{Path, PathBuf};

use crate::device_spec::{DeviceMount, validate_and_build_device_mount};
use crate::volume_spec::VolumeMount;

/// Default host directories searched for CDI JSON specifications.
pub const DEFAULT_CDI_DIRS: &[&str] = &["/etc/cdi", "/var/run/cdi"];

/// Resolved GPU passthrough edits to merge into a cold fragment run.
#[derive(Debug, Default, Clone)]
pub struct GpuResolution {
    pub devices: Vec<DeviceMount>,
    pub volumes: Vec<VolumeMount>,
    pub env: HashMap<String, String>,
}

#[derive(Debug, Deserialize)]
struct CdiSpec {
    #[serde(rename = "cdiVersion")]
    _cdi_version: String,
    kind: String,
    #[serde(default)]
    devices: Vec<CdiDevice>,
    #[serde(rename = "containerEdits", default)]
    container_edits: Option<CdiContainerEdits>,
}

#[derive(Debug, Deserialize)]
struct CdiDevice {
    name: String,
    #[serde(rename = "containerEdits", default)]
    container_edits: Option<CdiContainerEdits>,
}

#[derive(Debug, Deserialize, Default)]
struct CdiContainerEdits {
    #[serde(default)]
    env: Vec<String>,
    #[serde(rename = "deviceNodes", default)]
    device_nodes: Vec<CdiDeviceNode>,
    #[serde(default)]
    mounts: Vec<CdiMount>,
}

#[derive(Debug, Deserialize)]
struct CdiDeviceNode {
    path: String,
    #[serde(rename = "hostPath")]
    host_path: Option<String>,
    permissions: Option<String>,
}

#[derive(Debug, Deserialize)]
struct CdiMount {
    #[serde(rename = "hostPath")]
    host_path: String,
    #[serde(rename = "containerPath")]
    container_path: String,
    #[serde(default)]
    options: Vec<String>,
}

/// Resolves `--gpus <spec>` using host CDI specs (falling back to `/dev/dri`
/// render nodes for `all` when no CDI GPU specs exist).
pub fn resolve_gpu_spec(spec: &str, cdi_dirs: &[PathBuf]) -> Result<GpuResolution> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        bail!(
            "--gpus value must not be empty (try 'all', 'device=0', or a CDI ID like 'nvidia.com/gpu=all')"
        );
    }

    let specs = load_cdi_specs(cdi_dirs);

    // Explicit CDI qualified device ID (e.g., `nvidia.com/gpu=all`, `intel.com/gpu=0`).
    if let Some((kind, dev_name)) = trimmed.split_once('=')
        && kind.contains('/')
    {
        return resolve_cdi_qualified(&specs, kind, dev_name);
    }

    // Standard Docker-style `--gpus all` or `--gpus device=0,1`.
    let requested_names: Vec<String> = if trimmed == "all" {
        vec!["all".to_string()]
    } else if let Some(rest) = trimmed.strip_prefix("device=") {
        let list: Vec<String> = rest
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .collect();
        if list.is_empty() {
            bail!("--gpus device= requires at least one device index or name");
        }
        list
    } else {
        bail!(
            "unsupported --gpus value '{}': expected 'all', 'device=0[,1]', or a CDI ID ('vendor.com/gpu=name')",
            trimmed
        );
    };

    let gpu_specs: Vec<&CdiSpec> = specs
        .iter()
        .filter(|s| s.kind.ends_with("/gpu") || s.kind.contains("gpu"))
        .collect();

    if !gpu_specs.is_empty() {
        let mut res = GpuResolution::default();
        let mut matched_reqs: std::collections::HashSet<&str> = std::collections::HashSet::new();
        for cdi in gpu_specs {
            for req in &requested_names {
                if let Some(dev) = cdi.devices.iter().find(|d| d.name == *req) {
                    apply_edits(&mut res, cdi.container_edits.as_ref())?;
                    apply_edits(&mut res, dev.container_edits.as_ref())?;
                    matched_reqs.insert(req.as_str());
                } else if req == "all" && !cdi.devices.is_empty() {
                    apply_edits(&mut res, cdi.container_edits.as_ref())?;
                    for dev in &cdi.devices {
                        apply_edits(&mut res, dev.container_edits.as_ref())?;
                    }
                    matched_reqs.insert(req.as_str());
                }
            }
        }
        let missing: Vec<&str> = requested_names
            .iter()
            .map(String::as_str)
            .filter(|req| !matched_reqs.contains(req))
            .collect();
        if missing.is_empty() && !matched_reqs.is_empty() {
            dedup_resolution(&mut res);
            return Ok(res);
        }
        bail!(
            "CDI GPU specs found, but requested device(s) [{}] did not match '--gpus {}'",
            missing.join(", "),
            trimmed
        );
    }

    // Fallback when no CDI JSON specs are installed: pass through `/dev/dri` render/card nodes.
    if trimmed == "all" {
        let dri = discover_dri_devices(Path::new("/dev/dri"))?;
        if !dri.is_empty() {
            return Ok(GpuResolution {
                devices: dri,
                volumes: Vec::new(),
                env: HashMap::new(),
            });
        }
    }

    bail!(
        "no GPU devices found for '--gpus {}': no CDI specs in /etc/cdi or /var/run/cdi and no /dev/dri render nodes available",
        trimmed
    )
}

fn resolve_cdi_qualified(specs: &[CdiSpec], kind: &str, dev_name: &str) -> Result<GpuResolution> {
    let mut res = GpuResolution::default();
    let mut found = false;

    for cdi in specs.iter().filter(|s| s.kind == kind) {
        if let Some(dev) = cdi.devices.iter().find(|d| d.name == dev_name) {
            apply_edits(&mut res, cdi.container_edits.as_ref())?;
            apply_edits(&mut res, dev.container_edits.as_ref())?;
            found = true;
        }
    }

    if !found {
        bail!(
            "CDI device '{}={}' not found in configured CDI directories",
            kind,
            dev_name
        );
    }

    dedup_resolution(&mut res);
    Ok(res)
}

fn load_cdi_specs(cdi_dirs: &[PathBuf]) -> Vec<CdiSpec> {
    let mut out = Vec::new();
    for dir in cdi_dirs {
        let Ok(entries) = std::fs::read_dir(dir) else {
            continue;
        };
        let mut paths: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("json"))
            .collect();
        paths.sort();

        for path in paths {
            let Ok(raw) = std::fs::read_to_string(&path) else {
                continue;
            };
            match serde_json::from_str::<CdiSpec>(&raw) {
                Ok(spec) => out.push(spec),
                Err(e) => log::warn!("Skipping invalid CDI spec {}: {}", path.display(), e),
            }
        }
    }
    out
}

fn apply_edits(res: &mut GpuResolution, edits: Option<&CdiContainerEdits>) -> Result<()> {
    let Some(edits) = edits else {
        return Ok(());
    };

    for entry in &edits.env {
        if let Some((k, v)) = entry.split_once('=') {
            if k.is_empty() || k.starts_with("PHANTOM_") || k.contains('\0') || v.contains('\0') {
                continue;
            }
            res.env.insert(k.to_string(), v.to_string());
        }
    }

    for node in &edits.device_nodes {
        let host = node.host_path.as_deref().unwrap_or(&node.path);
        let read_only = node
            .permissions
            .as_deref()
            .map(|p| !p.contains('w'))
            .unwrap_or(false);
        let dev =
            validate_and_build_device_mount(Path::new(host), Path::new(&node.path), read_only)
                .with_context(|| format!("invalid CDI device node '{}'", host))?;
        res.devices.push(dev);
    }

    for m in &edits.mounts {
        if m.host_path.contains('\0') || m.container_path.contains('\0') {
            bail!("CDI mount paths must not contain NUL bytes");
        }
        let canonical = std::fs::canonicalize(&m.host_path)
            .with_context(|| format!("CDI mount source '{}' does not exist", m.host_path))?;
        let target = PathBuf::from(&m.container_path);
        if !target.is_absolute()
            || target == Path::new("/")
            || target
                .components()
                .any(|c| c == std::path::Component::ParentDir)
        {
            bail!("invalid CDI mount containerPath '{}'", m.container_path);
        }
        let read_only = m.options.iter().any(|o| o == "ro");
        res.volumes.push(VolumeMount {
            source: canonical,
            target,
            read_only,
            volume_name: None,
        });
    }

    Ok(())
}

fn dedup_resolution(res: &mut GpuResolution) {
    let mut seen_devs: std::collections::HashMap<(PathBuf, PathBuf), usize> =
        std::collections::HashMap::new();
    let mut deduped_devs: Vec<DeviceMount> = Vec::with_capacity(res.devices.len());
    for dev in res.devices.drain(..) {
        let key = (dev.host_path.clone(), dev.container_path.clone());
        if let Some(&idx) = seen_devs.get(&key) {
            deduped_devs[idx].read_only |= dev.read_only;
        } else {
            seen_devs.insert(key, deduped_devs.len());
            deduped_devs.push(dev);
        }
    }
    res.devices = deduped_devs;

    let mut seen_vols: std::collections::HashMap<(PathBuf, PathBuf), usize> =
        std::collections::HashMap::new();
    let mut deduped_vols: Vec<VolumeMount> = Vec::with_capacity(res.volumes.len());
    for vol in res.volumes.drain(..) {
        let key = (vol.source.clone(), vol.target.clone());
        if let Some(&idx) = seen_vols.get(&key) {
            deduped_vols[idx].read_only |= vol.read_only;
        } else {
            seen_vols.insert(key, deduped_vols.len());
            deduped_vols.push(vol);
        }
    }
    res.volumes = deduped_vols;
}

fn discover_dri_devices(dri_dir: &Path) -> Result<Vec<DeviceMount>> {
    let Ok(entries) = std::fs::read_dir(dri_dir) else {
        return Ok(Vec::new());
    };
    let mut paths: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .map(|n| n.starts_with("renderD") || n.starts_with("card"))
                .unwrap_or(false)
        })
        .collect();
    paths.sort();

    let mut out = Vec::new();
    for p in paths {
        if let Ok(dev) = validate_and_build_device_mount(&p, &p, false) {
            out.push(dev);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_cdi_spec_with_device_mount_and_env() {
        let tmp = tempfile::tempdir().unwrap();
        let mount_dir = tmp.path().join("driver-lib");
        std::fs::create_dir_all(&mount_dir).unwrap();

        let cdi_json = format!(
            r#"{{
  "cdiVersion": "0.6.0",
  "kind": "vendor.example/gpu",
  "containerEdits": {{
    "env": ["GPU_VENDOR=example"]
  }},
  "devices": [
    {{
      "name": "0",
      "containerEdits": {{
        "env": ["GPU_INDEX=0"],
        "deviceNodes": [
          {{ "path": "/dev/null", "hostPath": "/dev/null", "permissions": "rw" }}
        ],
        "mounts": [
          {{ "hostPath": "{}", "containerPath": "/usr/lib/gpu", "options": ["ro", "bind"] }}
        ]
      }}
    }}
  ]
}}"#,
            mount_dir.display()
        );
        std::fs::write(tmp.path().join("gpu.json"), cdi_json).unwrap();

        let res = resolve_gpu_spec("vendor.example/gpu=0", &[tmp.path().to_path_buf()]).unwrap();
        assert_eq!(res.devices.len(), 1);
        assert_eq!(res.devices[0].host_path, PathBuf::from("/dev/null"));
        assert!(!res.devices[0].read_only);
        assert_eq!(res.volumes.len(), 1);
        assert!(res.volumes[0].read_only);
        assert_eq!(
            res.env.get("GPU_VENDOR").map(String::as_str),
            Some("example")
        );
        assert_eq!(res.env.get("GPU_INDEX").map(String::as_str), Some("0"));

        // `all` also matches the GPU kind
        let all_res = resolve_gpu_spec("all", &[tmp.path().to_path_buf()]).unwrap();
        assert_eq!(all_res.devices.len(), 1);
    }

    #[test]
    fn fails_closed_on_missing_cdi_or_bad_spec() {
        let empty = tempfile::tempdir().unwrap();
        assert!(resolve_gpu_spec("", &[empty.path().to_path_buf()]).is_err());
        assert!(resolve_gpu_spec("nvidia.com/gpu=0", &[empty.path().to_path_buf()]).is_err());
        assert!(resolve_gpu_spec("bogus", &[empty.path().to_path_buf()]).is_err());
    }
}
