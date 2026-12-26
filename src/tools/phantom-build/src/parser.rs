//! Fragmentfile parser
//!
//! Parses Dockerfile-compatible Fragmentfiles with extensions

use pest::Parser;
use pest::iterators::Pair;
use pest_derive::Parser;
use std::path::Path;

#[derive(Parser)]
#[grammar = "fragmentfile.pest"]
pub struct FragmentfileParser;

/// Parsed Fragmentfile instruction
#[derive(Debug, Clone)]
pub enum Instruction {
    From {
        image: String,
        stage_name: Option<String>,
    },
    Run {
        command: Vec<String>,
        mounts: Vec<String>,
    },
    Copy {
        from_stage: Option<String>,
        sources: Vec<String>,
        destination: String,
    },
    Add {
        source: String,
        destination: String,
        checksum: Option<String>,
    },
    Workdir {
        path: String,
    },
    Env {
        key: String,
        value: String,
    },
    Expose {
        port: u16,
    },
    Cmd {
        args: Vec<String>,
    },
    Entrypoint {
        args: Vec<String>,
    },
    User {
        user: String,
    },
    Label {
        key: String,
        value: String,
    },
    Arg {
        name: String,
        default: Option<String>,
    },
    Volume {
        paths: Vec<String>,
    },
}

/// Parsed Fragmentfile
#[derive(Debug, Clone)]
pub struct Fragmentfile {
    pub instructions: Vec<Instruction>,
}

/// Validate a build stage name (non-empty ASCII alphanumeric, `_`, or `-`).
pub fn validate_stage_name(name: &str) -> anyhow::Result<()> {
    if name.is_empty()
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        anyhow::bail!(
            "Invalid stage name {:?}: must be non-empty and contain only ASCII alphanumeric characters, '_', or '-'",
            name
        );
    }
    Ok(())
}

impl Fragmentfile {
    /// Parse from file
    pub fn from_file<P: AsRef<Path>>(path: P) -> anyhow::Result<Self> {
        let content = std::fs::read_to_string(path)?;
        Self::from_string(&content)
    }

    /// Parse from string
    pub fn from_string(content: &str) -> anyhow::Result<Self> {
        let pairs = FragmentfileParser::parse(Rule::fragmentfile, content)
            .map_err(|e| anyhow::anyhow!("Parse error: {}", e))?;

        let mut instructions = Vec::new();

        for pair in pairs {
            for inner in pair.into_inner() {
                if let Some(instruction) = Self::parse_instruction(inner)? {
                    instructions.push(instruction);
                }
            }
        }

        let fragmentfile = Fragmentfile { instructions };
        fragmentfile.validate_stages()?;
        Ok(fragmentfile)
    }

    /// Validate stage names, uniqueness, and `COPY --from=<stage>` references.
    pub fn validate_stages(&self) -> anyhow::Result<()> {
        let mut defined_stages = std::collections::HashSet::new();
        let mut stage_count: usize = 0;
        for instruction in &self.instructions {
            match instruction {
                Instruction::From { stage_name, .. } => {
                    if let Some(name) = stage_name {
                        validate_stage_name(name)?;
                        let lower = name.to_ascii_lowercase();
                        if !defined_stages.insert(lower) {
                            anyhow::bail!("Duplicate stage name '{}'", name);
                        }
                    }
                    stage_count += 1;
                }
                Instruction::Copy {
                    from_stage: Some(stage),
                    ..
                } => {
                    validate_stage_name(stage)?;
                    if let Ok(index) = stage.parse::<usize>() {
                        let prior_stages = stage_count.saturating_sub(1);
                        if index >= prior_stages {
                            anyhow::bail!(
                                "COPY --from={} references undefined build stage index '{}'",
                                stage,
                                stage
                            );
                        }
                    } else {
                        let lower = stage.to_ascii_lowercase();
                        if !defined_stages.contains(&lower) {
                            anyhow::bail!(
                                "COPY --from={} references undefined build stage '{}'",
                                stage,
                                stage
                            );
                        }
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// Parse a `RUN` command argument string into either JSON-array exec form
    /// or a single raw shell-form command string (preserving quotes, pipes, and redirections).
    fn parse_run_args(raw: &str) -> anyhow::Result<Vec<String>> {
        let normalized = raw.replace("\\\r\n", " ").replace("\\\n", " ");
        let trimmed = normalized.trim();
        if trimmed.is_empty() {
            anyhow::bail!("RUN command cannot be empty");
        }
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            let parsed: Vec<String> = serde_json::from_str(trimmed)
                .map_err(|e| anyhow::anyhow!("Invalid JSON array command '{}': {}", trimmed, e))?;
            if parsed.is_empty() {
                anyhow::bail!("RUN JSON array command cannot be empty");
            }
            return Ok(parsed);
        }
        Ok(vec![trimmed.to_string()])
    }

    /// Parse a `CMD` or `ENTRYPOINT` argument string into either JSON-array exec form
    /// or shell form (`["/bin/sh", "-c", raw_cmd]`).
    fn parse_cmd_or_entrypoint_args(raw: &str) -> anyhow::Result<Vec<String>> {
        let normalized = raw.replace("\\\r\n", " ").replace("\\\n", " ");
        let trimmed = normalized.trim();
        if trimmed.is_empty() {
            anyhow::bail!("Command cannot be empty");
        }
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            let parsed: Vec<String> = serde_json::from_str(trimmed)
                .map_err(|e| anyhow::anyhow!("Invalid JSON array command '{}': {}", trimmed, e))?;
            if parsed.is_empty() {
                anyhow::bail!("JSON array command cannot be empty");
            }
            return Ok(parsed);
        }
        Ok(vec![
            "/bin/sh".to_string(),
            "-c".to_string(),
            trimmed.to_string(),
        ])
    }

    fn parse_instruction(pair: Pair<Rule>) -> anyhow::Result<Option<Instruction>> {
        match pair.as_rule() {
            Rule::instruction => {
                let inner = pair
                    .into_inner()
                    .next()
                    .ok_or_else(|| anyhow::anyhow!("Expected instruction content"))?;
                Self::parse_instruction(inner)
            }
            Rule::from_instruction => {
                let mut inner = pair.into_inner();
                let image = inner
                    .next()
                    .ok_or_else(|| anyhow::anyhow!("FROM instruction requires an image name"))?
                    .as_str()
                    .trim_matches('"')
                    .to_string();
                let stage_name = inner.next().map(|p| p.as_str().to_string());
                Ok(Some(Instruction::From { image, stage_name }))
            }

            Rule::run_instruction => {
                let mut mounts = Vec::new();
                let mut raw_cmd: Option<String> = None;

                for inner_pair in pair.into_inner() {
                    match inner_pair.as_rule() {
                        Rule::run_mount => {
                            mounts.push(inner_pair.as_str().to_string());
                        }
                        Rule::rest_of_line => {
                            raw_cmd = Some(inner_pair.as_str().to_string());
                        }
                        _ => {}
                    }
                }

                let raw =
                    raw_cmd.ok_or_else(|| anyhow::anyhow!("RUN instruction requires a command"))?;
                let command = Self::parse_run_args(&raw)?;
                Ok(Some(Instruction::Run { command, mounts }))
            }

            Rule::copy_instruction => {
                let mut from_stage: Option<String> = None;
                let mut paths: Vec<String> = Vec::new();

                for inner_pair in pair.into_inner() {
                    match inner_pair.as_rule() {
                        Rule::copy_from => {
                            if let Some(stage) = inner_pair.as_str().strip_prefix("--from=") {
                                from_stage = Some(stage.to_string());
                            }
                        }
                        Rule::path => {
                            paths.push(inner_pair.as_str().trim_matches('"').to_string());
                        }
                        _ => {}
                    }
                }

                if paths.len() < 2 {
                    return Err(anyhow::anyhow!(
                        "COPY requires at least two arguments (source and destination)"
                    ));
                }

                let destination = paths
                    .pop()
                    .ok_or_else(|| anyhow::anyhow!("COPY instruction requires a destination"))?;
                let sources = paths;

                Ok(Some(Instruction::Copy {
                    from_stage,
                    sources,
                    destination,
                }))
            }

            Rule::add_instruction => {
                let mut inner = pair.into_inner();
                let source = inner
                    .next()
                    .ok_or_else(|| anyhow::anyhow!("ADD instruction requires a source"))?
                    .as_str()
                    .trim_matches('"')
                    .to_string();
                let destination = inner
                    .next()
                    .ok_or_else(|| anyhow::anyhow!("ADD instruction requires a destination"))?
                    .as_str()
                    .trim_matches('"')
                    .to_string();
                // Note: checksum parsing would require additional grammar rules
                // For now, checksum can be specified via comment or future enhancement
                Ok(Some(Instruction::Add {
                    source,
                    destination,
                    checksum: None,
                }))
            }

            Rule::workdir_instruction => {
                let path = pair
                    .into_inner()
                    .next()
                    .ok_or_else(|| anyhow::anyhow!("WORKDIR instruction requires a path"))?
                    .as_str()
                    .trim_matches('"')
                    .to_string();
                Ok(Some(Instruction::Workdir { path }))
            }

            Rule::env_instruction => {
                let mut inner = pair.into_inner();
                let key = inner
                    .next()
                    .ok_or_else(|| anyhow::anyhow!("ENV instruction requires a key"))?
                    .as_str()
                    .to_string();
                let value = inner
                    .next()
                    .ok_or_else(|| anyhow::anyhow!("ENV instruction requires a value"))?
                    .as_str()
                    .trim_matches('"')
                    .to_string();
                Ok(Some(Instruction::Env { key, value }))
            }

            Rule::cmd_instruction => {
                let raw = pair
                    .into_inner()
                    .next()
                    .ok_or_else(|| anyhow::anyhow!("CMD instruction requires arguments"))?
                    .as_str();
                let args = Self::parse_cmd_or_entrypoint_args(raw)?;
                Ok(Some(Instruction::Cmd { args }))
            }

            Rule::entrypoint_instruction => {
                let raw = pair
                    .into_inner()
                    .next()
                    .ok_or_else(|| anyhow::anyhow!("ENTRYPOINT instruction requires arguments"))?
                    .as_str();
                let args = Self::parse_cmd_or_entrypoint_args(raw)?;
                Ok(Some(Instruction::Entrypoint { args }))
            }

            Rule::user_instruction => {
                let user = pair
                    .into_inner()
                    .next()
                    .ok_or_else(|| anyhow::anyhow!("USER instruction requires a user name"))?
                    .as_str()
                    .trim_matches('"')
                    .to_string();
                Ok(Some(Instruction::User { user }))
            }

            Rule::arg_instruction => {
                let mut inner = pair.into_inner();
                let name = inner
                    .next()
                    .ok_or_else(|| anyhow::anyhow!("ARG instruction requires a name"))?
                    .as_str()
                    .to_string();
                let default = inner
                    .next()
                    .map(|p| p.as_str().trim_matches('"').to_string());
                Ok(Some(Instruction::Arg { name, default }))
            }

            Rule::label_instruction => {
                let mut inner = pair.into_inner();
                let key = inner
                    .next()
                    .ok_or_else(|| anyhow::anyhow!("LABEL instruction requires a key"))?
                    .as_str()
                    .to_string();
                let value = inner
                    .next()
                    .ok_or_else(|| anyhow::anyhow!("LABEL instruction requires a value"))?
                    .as_str()
                    .trim_matches('"')
                    .to_string();
                Ok(Some(Instruction::Label { key, value }))
            }

            Rule::expose_instruction => {
                let port_str = pair
                    .into_inner()
                    .next()
                    .ok_or_else(|| anyhow::anyhow!("EXPOSE instruction requires a port number"))?
                    .as_str();
                let port = port_str
                    .parse()
                    .map_err(|e| anyhow::anyhow!("Invalid port number '{}': {}", port_str, e))?;
                Ok(Some(Instruction::Expose { port }))
            }

            Rule::volume_instruction => {
                let paths: Vec<String> = pair
                    .into_inner()
                    .map(|p| p.as_str().trim_matches('"').to_string())
                    .collect();
                Ok(Some(Instruction::Volume { paths }))
            }

            _ => Ok(None),
        }
    }

    /// Get all build stages (for multi-stage builds)
    pub fn stages(&self) -> Vec<BuildStage> {
        let mut stages = Vec::new();
        let mut current_stage = BuildStage {
            name: None,
            base_image: String::new(),
            instructions: Vec::new(),
        };

        for instruction in &self.instructions {
            match instruction {
                Instruction::From { image, stage_name } => {
                    if !current_stage.base_image.is_empty() {
                        stages.push(current_stage.clone());
                    }
                    current_stage = BuildStage {
                        name: stage_name.clone(),
                        base_image: image.clone(),
                        instructions: Vec::new(),
                    };
                }
                _ => {
                    current_stage.instructions.push(instruction.clone());
                }
            }
        }

        if !current_stage.base_image.is_empty() {
            stages.push(current_stage);
        }

        stages
    }
}

/// A build stage (for multi-stage builds)
#[derive(Debug, Clone)]
pub struct BuildStage {
    pub name: Option<String>,
    pub base_image: String,
    pub instructions: Vec<Instruction>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_simple_fragmentfile() {
        let content = r#"
FROM rust:1.75-alpine
WORKDIR /app
COPY . .
RUN cargo build --release
CMD ["./target/release/app"]
"#;

        let fragmentfile = Fragmentfile::from_string(content).unwrap();
        assert_eq!(fragmentfile.instructions.len(), 5);
    }

    #[test]
    fn test_parse_multistage() {
        let content = r#"
FROM rust:1.75 AS builder
WORKDIR /build
COPY . .
RUN cargo build --release

FROM alpine:3.18
COPY --from=builder /build/target/release/app /usr/local/bin/
CMD ["app"]
"#;

        let fragmentfile = Fragmentfile::from_string(content).unwrap();
        let stages = fragmentfile.stages();
        assert_eq!(stages.len(), 2);
        assert_eq!(stages[0].name, Some("builder".to_string()));
    }

    #[test]
    fn test_parse_multistage_case_insensitive_as_and_hyphen_name() {
        let content = r#"
FROM rust:1.75 as my-builder_1
WORKDIR /build
RUN cargo build --release

FROM alpine:3.18 As runtime-stage
COPY --from=my-builder_1 /build/app /usr/local/bin/app
"#;

        let fragmentfile = Fragmentfile::from_string(content).unwrap();
        let stages = fragmentfile.stages();
        assert_eq!(stages.len(), 2);
        assert_eq!(stages[0].name.as_deref(), Some("my-builder_1"));
        assert_eq!(stages[1].name.as_deref(), Some("runtime-stage"));
        match &stages[1].instructions[0] {
            Instruction::Copy {
                from_stage,
                sources,
                destination,
            } => {
                assert_eq!(from_stage.as_deref(), Some("my-builder_1"));
                assert_eq!(sources, &vec!["/build/app".to_string()]);
                assert_eq!(destination, "/usr/local/bin/app");
            }
            other => panic!("expected Copy instruction, got {other:?}"),
        }
    }

    #[test]
    fn test_parse_rejects_duplicate_stage_names() {
        let content = r#"
FROM alpine:3.18 AS dup
RUN true

FROM alpine:3.18 as dup
RUN true
"#;
        let err = Fragmentfile::from_string(content).unwrap_err();
        assert!(err.to_string().contains("Duplicate stage name 'dup'"));
    }

    #[test]
    fn test_parse_rejects_unknown_copy_from_stage() {
        let content = r#"
FROM alpine:3.18 AS runtime
COPY --from=nonexistent /app /app
"#;
        let err = Fragmentfile::from_string(content).unwrap_err();
        assert!(
            err.to_string()
                .contains("undefined build stage 'nonexistent'"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn test_validate_stage_name_rules() {
        assert!(validate_stage_name("builder").is_ok());
        assert!(validate_stage_name("stage-1_a").is_ok());
        assert!(validate_stage_name("").is_err());
        assert!(validate_stage_name("bad.name").is_err());
        assert!(validate_stage_name("bad/name").is_err());
        assert!(validate_stage_name("../evil").is_err());
    }

    #[test]
    fn test_parse_shell_form_run_and_json_array_cmd_entrypoint() {
        let content = r#"
FROM scratch
RUN echo "BUILT" > /app/built.txt
RUN ["echo", "hi"]
CMD ["/bin/sh", "-c", "echo hi"]
ENTRYPOINT ["/app/bin"]
"#;
        let ff = Fragmentfile::from_string(content).unwrap();
        assert_eq!(ff.instructions.len(), 5);

        match &ff.instructions[1] {
            Instruction::Run { command, mounts } => {
                assert!(mounts.is_empty());
                assert_eq!(command, &vec![r#"echo "BUILT" > /app/built.txt"#.to_string()]);
            }
            other => panic!("expected shell-form Run, got {other:?}"),
        }

        match &ff.instructions[2] {
            Instruction::Run { command, .. } => {
                assert_eq!(command, &vec!["echo".to_string(), "hi".to_string()]);
            }
            other => panic!("expected exec-form Run, got {other:?}"),
        }

        match &ff.instructions[3] {
            Instruction::Cmd { args } => {
                assert_eq!(
                    args,
                    &vec!["/bin/sh".to_string(), "-c".to_string(), "echo hi".to_string()]
                );
            }
            other => panic!("expected JSON-array Cmd, got {other:?}"),
        }

        match &ff.instructions[4] {
            Instruction::Entrypoint { args } => {
                assert_eq!(args, &vec!["/app/bin".to_string()]);
            }
            other => panic!("expected JSON-array Entrypoint, got {other:?}"),
        }
    }

    #[test]
    fn test_parse_shell_form_cmd_and_run_mount() {
        let content = r#"
FROM scratch
RUN --mount=type=secret,id=tok echo ok
CMD echo hello world
"#;
        let ff = Fragmentfile::from_string(content).unwrap();
        match &ff.instructions[1] {
            Instruction::Run { command, mounts } => {
                assert_eq!(mounts, &vec!["--mount=type=secret,id=tok".to_string()]);
                assert_eq!(command, &vec!["echo ok".to_string()]);
            }
            other => panic!("expected Run with mount, got {other:?}"),
        }
        match &ff.instructions[2] {
            Instruction::Cmd { args } => {
                assert_eq!(
                    args,
                    &vec![
                        "/bin/sh".to_string(),
                        "-c".to_string(),
                        "echo hello world".to_string()
                    ]
                );
            }
            other => panic!("expected shell-form Cmd, got {other:?}"),
        }
    }

    #[test]
    fn test_parse_case_insensitive_and_numeric_copy_from_and_var_paths() {
        let content = r#"
FROM scratch AS Builder
COPY "${SRC}/file.txt" $DST/

FROM scratch AS Runtime
COPY --from=builder /app /app
COPY --from=0 /out /out
"#;
        let ff = Fragmentfile::from_string(content).unwrap();
        assert_eq!(ff.stages().len(), 2);

        // Duplicate stage name differing only by case must be rejected
        let dup = r#"
FROM scratch AS Dup
FROM scratch AS dup
"#;
        assert!(Fragmentfile::from_string(dup).is_err());

        // Self/future numeric index must be rejected
        let bad_idx = r#"
FROM scratch
FROM scratch
COPY --from=1 /out /out
"#;
        assert!(Fragmentfile::from_string(bad_idx).is_err());
    }
}
