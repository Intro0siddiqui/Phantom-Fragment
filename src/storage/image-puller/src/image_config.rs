#![deny(unsafe_code)]
//! OCI image runtime configuration persistence, command resolution, and
//! environment variable / env-file parsing.

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Deserializer, Serialize};
use std::fs;
use std::path::Path;

/// File name stored inside an extracted image directory alongside its rootfs.
pub const IMAGE_CONFIG_FILE: &str = "phantom-config.json";

/// Typed OCI image runtime configuration persisted as `phantom-config.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OciImageConfig {
    /// Default entrypoint executable and fixed arguments.
    #[serde(default)]
    pub entrypoint: Option<Vec<String>>,

    /// Default command arguments.
    #[serde(default)]
    pub cmd: Option<Vec<String>>,

    /// Environment variables in `KEY=VALUE` format.
    #[serde(default)]
    pub env: Vec<String>,

    /// Default working directory inside the container.
    ///
    /// Accepts `"workdir"` as an alias for backwards compatibility with images
    /// produced by `phantom-build`.
    #[serde(default, alias = "workdir")]
    pub working_dir: Option<String>,

    /// Default user specification (`user[:group]` or `uid[:gid]`).
    #[serde(default)]
    pub user: Option<String>,

    /// Exposed ports (e.g., `"80/tcp"` or `"8080"`).
    ///
    /// Accepts either strings (OCI style) or unsigned integers (`phantom-build`
    /// style) during deserialization.
    #[serde(default, deserialize_with = "deserialize_exposed_ports")]
    pub exposed_ports: Vec<String>,
}

impl From<oci_registry_rs::ImageRuntimeConfig> for OciImageConfig {
    fn from(cfg: oci_registry_rs::ImageRuntimeConfig) -> Self {
        Self {
            entrypoint: cfg.entrypoint,
            cmd: cfg.cmd,
            env: cfg.env,
            working_dir: cfg.working_dir,
            user: cfg.user,
            exposed_ports: cfg.exposed_ports,
        }
    }
}

#[derive(Deserialize)]
#[serde(untagged)]
enum PortEntry {
    Str(String),
    Num(u64),
}

fn deserialize_exposed_ports<'de, D>(deserializer: D) -> std::result::Result<Vec<String>, D::Error>
where
    D: Deserializer<'de>,
{
    let entries: Vec<PortEntry> = Vec::deserialize(deserializer)?;
    Ok(entries
        .into_iter()
        .map(|entry| match entry {
            PortEntry::Str(s) => s,
            PortEntry::Num(n) => n.to_string(),
        })
        .collect())
}

/// Write `config` atomically to `<image_path>/phantom-config.json`.
pub fn write_image_config(image_path: &Path, config: &OciImageConfig) -> Result<()> {
    fs::create_dir_all(image_path)
        .with_context(|| format!("Failed to create image directory: {}", image_path.display()))?;
    let json =
        serde_json::to_string_pretty(config).context("Failed to serialize OciImageConfig")?;
    let tmp_path = image_path.join(format!(".{IMAGE_CONFIG_FILE}.tmp.{}", uuid::Uuid::new_v4()));
    let final_path = image_path.join(IMAGE_CONFIG_FILE);

    if let Err(err) = fs::write(&tmp_path, json) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err)
            .with_context(|| format!("Failed to write temp image config: {}", tmp_path.display()));
    }
    if let Err(err) = fs::rename(&tmp_path, &final_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err)
            .with_context(|| format!("Failed to publish image config: {}", final_path.display()));
    }
    Ok(())
}

/// Read `<image_path>/phantom-config.json`, returning `None` if missing,
/// unreadable, or invalid JSON.
pub fn read_image_config(image_path: &Path) -> Option<OciImageConfig> {
    let config_path = image_path.join(IMAGE_CONFIG_FILE);
    let content = fs::read_to_string(&config_path).ok()?;
    serde_json::from_str(&content).ok()
}

/// Resolve the final container command following standard OCI semantics:
///
/// - If `entrypoint_override` is `Some(ep)`, use `ep` and ignore `config.cmd`
///   (appending `cli_cmd` only if non-empty).
/// - Else if `cli_cmd` is non-empty, append `cli_cmd` to `config.entrypoint`
///   when present, otherwise use `cli_cmd` alone.
/// - Else use `config.entrypoint` followed by `config.cmd`.
pub fn resolve_command(
    config: &OciImageConfig,
    entrypoint_override: Option<&[String]>,
    cli_cmd: &[String],
) -> Vec<String> {
    let mut final_cmd = Vec::new();

    if let Some(ep) = entrypoint_override {
        final_cmd.extend(ep.iter().cloned());
        if !cli_cmd.is_empty() {
            final_cmd.extend(cli_cmd.iter().cloned());
        }
        return final_cmd;
    }

    if !cli_cmd.is_empty() {
        if let Some(ep) = &config.entrypoint {
            final_cmd.extend(ep.iter().cloned());
        }
        final_cmd.extend(cli_cmd.iter().cloned());
        return final_cmd;
    }

    if let Some(ep) = &config.entrypoint {
        final_cmd.extend(ep.iter().cloned());
    }
    if let Some(cmd) = &config.cmd {
        final_cmd.extend(cmd.iter().cloned());
    }
    final_cmd
}

/// Validate an environment variable key, rejecting empty strings, NUL bytes,
/// whitespace, and `=`.
fn validate_env_key(key: &str) -> Result<()> {
    if key.is_empty() {
        bail!("Environment variable key cannot be empty");
    }
    if key.contains('\0') {
        bail!("Environment variable key cannot contain NUL byte");
    }
    if key.contains('=') {
        bail!("Environment variable key cannot contain '=': {:?}", key);
    }
    if key.chars().any(char::is_whitespace) {
        bail!(
            "Environment variable key cannot contain whitespace: {:?}",
            key
        );
    }
    Ok(())
}

/// Parse a single `-e` / `--env` argument (`KEY=VAL` or bare `KEY` inherited
/// from the host environment).
///
/// Rejects empty keys, NUL bytes, whitespace in keys, and unset bare keys.
pub fn parse_env_arg(raw: &str) -> Result<(String, String)> {
    if raw.contains('\0') {
        bail!("Environment variable entry cannot contain NUL byte");
    }

    if let Some((key, val)) = raw.split_once('=') {
        validate_env_key(key)?;
        Ok((key.to_string(), val.to_string()))
    } else {
        validate_env_key(raw)?;
        let val = std::env::var(raw)
            .with_context(|| format!("Environment variable {:?} is not set on host", raw))?;
        if val.contains('\0') {
            bail!("Inherited environment variable {:?} contains NUL byte", raw);
        }
        Ok((raw.to_string(), val))
    }
}

/// Strip matching surrounding single or double quotes from a value.
/// Fails closed if the value begins with a quote without a matching closing quote.
fn unquote_env_value(val: &str, line_no: usize) -> Result<String> {
    let first = val.chars().next();
    match first {
        Some(quote @ ('"' | '\'')) => {
            if val.len() >= 2 && val.ends_with(quote) {
                let inner = &val[1..val.len() - 1];
                let mut chars = inner.chars();
                while let Some(c) = chars.next() {
                    if quote == '"' && c == '\\' {
                        let _ = chars.next();
                        continue;
                    }
                    if c == quote {
                        // Opening quote closed before end of value (e.g. `"a" "b"`).
                        // Leave raw value intact rather than stripping unrelated outer quotes.
                        return Ok(val.to_string());
                    }
                }
                Ok(inner.to_string())
            } else {
                bail!("Line {line_no}: unterminated quote in environment value");
            }
        }
        _ => Ok(val.to_string()),
    }
}

/// Parse an `--env-file` file into `(KEY, VALUE)` pairs.
///
/// - Ignores blank lines and lines starting with `#` (after trimming).
/// - Supports optional leading `export `.
/// - Supports `KEY=VAL` with optional matching single or double quotes.
/// - Supports bare `KEY` inherited from the host environment.
/// - Rejects NUL bytes, invalid keys, unterminated quotes, and unset bare keys.
pub fn parse_env_file(path: &Path) -> Result<Vec<(String, String)>> {
    let content = fs::read_to_string(path)
        .with_context(|| format!("Failed to read env file: {}", path.display()))?;

    let mut entries = Vec::new();
    for (idx, raw_line) in content.lines().enumerate() {
        let line_no = idx + 1;
        if raw_line.contains('\0') {
            bail!("Line {line_no}: environment file entry cannot contain NUL byte");
        }

        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line
            .strip_prefix("export ")
            .map(str::trim_start)
            .unwrap_or(line);

        if let Some((key, raw_val)) = line.split_once('=') {
            validate_env_key(key).with_context(|| format!("Line {line_no}: invalid env key"))?;
            let val = unquote_env_value(raw_val, line_no)?;
            entries.push((key.to_string(), val));
        } else {
            validate_env_key(line).with_context(|| format!("Line {line_no}: invalid env key"))?;
            let val = std::env::var(line).with_context(|| {
                format!("Line {line_no}: environment variable {line:?} is not set on host")
            })?;
            if val.contains('\0') {
                bail!("Line {line_no}: inherited environment variable {line:?} contains NUL byte");
            }
            entries.push((line.to_string(), val));
        }
    }

    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU32, Ordering};

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(label: &str) -> Self {
            static COUNTER: AtomicU32 = AtomicU32::new(0);
            let n = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "phantom-img-cfg-test-{label}-{}-{n}",
                std::process::id()
            ));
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

    #[test]
    fn test_config_roundtrip_and_read() {
        let dir = TempDir::new("roundtrip");
        let cfg = OciImageConfig {
            entrypoint: Some(vec!["/usr/bin/app".to_string()]),
            cmd: Some(vec!["--port".to_string(), "8080".to_string()]),
            env: vec!["PATH=/usr/bin".to_string(), "MODE=prod".to_string()],
            working_dir: Some("/srv/app".to_string()),
            user: Some("1000:1000".to_string()),
            exposed_ports: vec!["8080/tcp".to_string()],
        };

        write_image_config(dir.path(), &cfg).unwrap();
        let loaded = read_image_config(dir.path()).unwrap();
        assert_eq!(loaded, cfg);
    }

    #[test]
    fn test_config_backwards_compat_empty_and_partial() {
        let empty: OciImageConfig = serde_json::from_str("{}").unwrap();
        assert_eq!(empty, OciImageConfig::default());

        // Legacy phantom-cli format: only entrypoint, cmd, user
        let cli_json = r#"{"entrypoint": null, "cmd": ["/bin/sh"], "user": "root"}"#;
        let cli_cfg: OciImageConfig = serde_json::from_str(cli_json).unwrap();
        assert_eq!(cli_cfg.entrypoint, None);
        assert_eq!(cli_cfg.cmd, Some(vec!["/bin/sh".to_string()]));
        assert_eq!(cli_cfg.user.as_deref(), Some("root"));
        assert!(cli_cfg.env.is_empty());
        assert_eq!(cli_cfg.working_dir, None);
        assert!(cli_cfg.exposed_ports.is_empty());

        // Legacy phantom-build format: workdir alias & integer exposed_ports
        let build_json = r#"{
            "entrypoint": ["/app"],
            "env": ["A=1"],
            "workdir": "/work",
            "user": "app",
            "exposed_ports": [80, 443]
        }"#;
        let build_cfg: OciImageConfig = serde_json::from_str(build_json).unwrap();
        assert_eq!(build_cfg.working_dir.as_deref(), Some("/work"));
        assert_eq!(build_cfg.exposed_ports, vec!["80", "443"]);
    }

    #[test]
    fn test_read_image_config_missing_and_corrupt() {
        let dir = TempDir::new("missing");
        assert_eq!(read_image_config(dir.path()), None);

        fs::write(dir.path().join(IMAGE_CONFIG_FILE), "{not valid json").unwrap();
        assert_eq!(read_image_config(dir.path()), None);
    }

    #[test]
    fn test_resolve_command_matrix() {
        let vec_s =
            |items: &[&str]| -> Vec<String> { items.iter().map(|s| s.to_string()).collect() };

        let both = OciImageConfig {
            entrypoint: Some(vec_s(&["/bin/ep", "--flag"])),
            cmd: Some(vec_s(&["--default"])),
            ..Default::default()
        };
        let ep_only = OciImageConfig {
            entrypoint: Some(vec_s(&["/bin/ep"])),
            cmd: None,
            ..Default::default()
        };
        let cmd_only = OciImageConfig {
            entrypoint: None,
            cmd: Some(vec_s(&["/bin/default-cmd", "arg"])),
            ..Default::default()
        };
        let neither = OciImageConfig::default();

        // 1. Neither override nor cli_cmd: entrypoint + cmd
        assert_eq!(
            resolve_command(&both, None, &[]),
            vec_s(&["/bin/ep", "--flag", "--default"])
        );
        assert_eq!(resolve_command(&ep_only, None, &[]), vec_s(&["/bin/ep"]));
        assert_eq!(
            resolve_command(&cmd_only, None, &[]),
            vec_s(&["/bin/default-cmd", "arg"])
        );
        assert_eq!(resolve_command(&neither, None, &[]), Vec::<String>::new());

        // 2. cli_cmd without entrypoint_override: append to entrypoint if present, else cli_cmd
        assert_eq!(
            resolve_command(&both, None, &vec_s(&["--user"])),
            vec_s(&["/bin/ep", "--flag", "--user"])
        );
        assert_eq!(
            resolve_command(&cmd_only, None, &vec_s(&["/bin/custom"])),
            vec_s(&["/bin/custom"])
        );
        assert_eq!(
            resolve_command(&neither, None, &vec_s(&["echo", "hi"])),
            vec_s(&["echo", "hi"])
        );

        // 3. entrypoint_override without cli_cmd: replace entrypoint and ignore image cmd
        let override_ep = vec_s(&["/bin/override"]);
        assert_eq!(
            resolve_command(&both, Some(&override_ep), &[]),
            vec_s(&["/bin/override"])
        );
        assert_eq!(
            resolve_command(&cmd_only, Some(&override_ep), &[]),
            vec_s(&["/bin/override"])
        );

        // 4. entrypoint_override with cli_cmd: replace entrypoint and append cli_cmd
        assert_eq!(
            resolve_command(&both, Some(&override_ep), &vec_s(&["-c", "id"])),
            vec_s(&["/bin/override", "-c", "id"])
        );
    }

    #[test]
    fn test_parse_env_arg_valid() {
        assert_eq!(
            parse_env_arg("FOO=bar").unwrap(),
            ("FOO".to_string(), "bar".to_string())
        );
        assert_eq!(
            parse_env_arg("EMPTY=").unwrap(),
            ("EMPTY".to_string(), String::new())
        );
        assert_eq!(
            parse_env_arg("EQ=a=b=c").unwrap(),
            ("EQ".to_string(), "a=b=c".to_string())
        );
        assert_eq!(
            parse_env_arg("SPACE_VAL=hello world").unwrap(),
            ("SPACE_VAL".to_string(), "hello world".to_string())
        );

        // Inherit known host variable
        let path_val = std::env::var("PATH").expect("PATH is set");
        assert_eq!(
            parse_env_arg("PATH").unwrap(),
            ("PATH".to_string(), path_val)
        );
    }

    #[test]
    fn test_parse_env_arg_rejects_invalid() {
        for bad in [
            "",
            "=value",
            "BAD KEY=val",
            "TAB\tKEY=val",
            "BAD\0KEY=val",
            "KEY=bad\0val",
            "BAD\0KEY",
            "BAD KEY",
            "PHANTOM_DEFINITELY_UNSET_ENV_VAR_998877",
        ] {
            assert!(
                parse_env_arg(bad).is_err(),
                "expected parse_env_arg({bad:?}) to fail"
            );
        }
    }

    #[test]
    fn test_parse_env_file_valid() {
        let dir = TempDir::new("envfile");
        let file = dir.path().join("test.env");
        fs::write(
            &file,
            "\
# Top comment

   # Indented comment
PLAIN=value
EMPTY=
WITH_EQ=a=b=c
SINGLE='quoted value'
DOUBLE=\"double quoted\"
MULTI=\"a\" \"b\"
export EXPORTED=yes
PATH
",
        )
        .unwrap();

        let path_val = std::env::var("PATH").expect("PATH is set");
        let parsed = parse_env_file(&file).unwrap();
        assert_eq!(
            parsed,
            vec![
                ("PLAIN".to_string(), "value".to_string()),
                ("EMPTY".to_string(), String::new()),
                ("WITH_EQ".to_string(), "a=b=c".to_string()),
                ("SINGLE".to_string(), "quoted value".to_string()),
                ("DOUBLE".to_string(), "double quoted".to_string()),
                ("MULTI".to_string(), "\"a\" \"b\"".to_string()),
                ("EXPORTED".to_string(), "yes".to_string()),
                ("PATH".to_string(), path_val),
            ]
        );
    }

    #[test]
    fn test_parse_env_file_rejects_invalid() {
        let dir = TempDir::new("envfile-bad");

        let nul_file = dir.path().join("nul.env");
        fs::write(&nul_file, "FOO=bar\0baz\n").unwrap();
        assert!(parse_env_file(&nul_file).is_err());

        let bad_key = dir.path().join("badkey.env");
        fs::write(&bad_key, "BAD KEY=val\n").unwrap();
        assert!(parse_env_file(&bad_key).is_err());

        let unclosed = dir.path().join("unclosed.env");
        fs::write(&unclosed, "FOO=\"bar\n").unwrap();
        assert!(parse_env_file(&unclosed).is_err());

        let unset = dir.path().join("unset.env");
        fs::write(&unset, "PHANTOM_DEFINITELY_UNSET_ENV_VAR_998877\n").unwrap();
        assert!(parse_env_file(&unset).is_err());

        assert!(parse_env_file(&dir.path().join("does-not-exist.env")).is_err());
    }
}
