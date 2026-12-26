use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

pub fn chrono_lite_timestamp() -> String {
    let duration = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let secs = duration.as_secs();
    let hours = (secs % 86400) / 3600;
    let mins = (secs % 3600) / 60;
    let secs_of_day = secs % 60;
    format!("{:02}:{:02}:{:02}", hours, mins, secs_of_day)
}

pub fn parse_run_args(
    image_or_command: Option<String>,
    mut command: Vec<String>,
) -> (Option<String>, Vec<String>) {
    if let Some(first_arg) = image_or_command {
        if is_image_name(&first_arg) {
            return (Some(first_arg), command);
        }
        // Fallback: check if rootfs exists for this name (it's an image)
        if has_rootfs(&first_arg) {
            return (Some(first_arg), command);
        }
        // Otherwise treat as command
        command.insert(0, first_arg);
        return (None, command);
    }
    (None, command)
}

fn has_rootfs(name: &str) -> bool {
    if name.is_empty()
        || name.starts_with('/')
        || name.starts_with("./")
        || name.starts_with("../")
        || name.contains("..")
    {
        return false;
    }
    if let Ok(home) = std::env::var("HOME") {
        let rootfs_path = PathBuf::from(home)
            .join(".phantom")
            .join("rootfs")
            .join(name);
        return rootfs_path.exists();
    }
    false
}

pub fn is_image_name(s: &str) -> bool {
    // Docker/OCI image with registry tag
    if s.contains(':') && !s.starts_with('/') && !s.starts_with("./") {
        return true;
    }
    // Absolute path to local image/directory
    if s.starts_with('/') || s.starts_with("./") || s.starts_with("../") {
        return false;
    }
    // Starts with dash - likely a flag, not an image
    if s.starts_with('-') {
        return false;
    }
    // Common container image names (single word, no slash = likely image)
    if !s.contains('/') {
        return true;
    }
    // Has slash but no dots and looks like path - might be command
    if s.contains('/') && !s.contains('.') {
        // Could be either image (registry/name) or command path
        // Default to image for backward compatibility with registry names
        return true;
    }
    false
}

pub fn strip_timestamp(line: &str) -> String {
    if let Some((_prefix, rest)) = line.split_once(" │ ") {
        return rest.to_string();
    }
    line.to_string()
}

pub fn tail_file(path: PathBuf, n: usize) -> anyhow::Result<Vec<String>> {
    use std::collections::VecDeque;

    let file = File::open(path)?;
    if n == 0 {
        return Ok(Vec::new());
    }
    let reader = BufReader::new(file);
    let mut ring = VecDeque::with_capacity(n);
    for line in reader.lines().map_while(Result::ok) {
        if ring.len() == n {
            ring.pop_front();
        }
        ring.push_back(line);
    }

    Ok(ring.into_iter().collect())
}

pub fn read_file_lines(path: PathBuf) -> anyhow::Result<Vec<String>> {
    let file = File::open(path)?;
    let reader = BufReader::new(file);
    Ok(reader.lines().map_while(Result::ok).collect())
}

pub fn get_log_path(name: &str) -> PathBuf {
    use crate::config::PhantomPaths;
    let paths = PhantomPaths::new();
    paths.logs().join(format!("{}.log", name.replace('/', "-")))
}

pub async fn follow_file(
    path: PathBuf,
) -> anyhow::Result<impl tokio_stream::Stream<Item = std::io::Result<String>>> {
    let start_offset = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
    follow_file_from(path, start_offset).await
}

pub async fn follow_file_from(
    path: PathBuf,
    start_offset: u64,
) -> anyhow::Result<impl tokio_stream::Stream<Item = std::io::Result<String>>> {
    use std::io::SeekFrom;
    use std::time::Duration;
    use tokio::fs::File;
    use tokio::io::{AsyncBufReadExt, AsyncSeekExt, BufReader};

    let mut file = File::open(&path).await?;
    let current_len = file.metadata().await.map(|m| m.len()).unwrap_or(0);
    let initial_pos = start_offset.min(current_len);
    file.seek(SeekFrom::Start(initial_pos)).await?;
    let reader = BufReader::new(file);

    Ok(tokio_stream::wrappers::ReceiverStream::new({
        let (tx, rx) = tokio::sync::mpsc::channel(64);
        tokio::spawn(async move {
            let mut reader = reader;
            let mut pos = initial_pos;
            let mut line = String::new();
            loop {
                line.clear();
                match reader.read_line(&mut line).await {
                    Ok(0) => {
                        tokio::time::sleep(Duration::from_millis(200)).await;
                        if tx.is_closed() {
                            break;
                        }
                        if let Ok(meta) = tokio::fs::metadata(&path).await
                            && meta.len() < pos
                        {
                            // File was truncated/rotated; reopen from beginning.
                            if let Ok(reopened) = File::open(&path).await {
                                reader = BufReader::new(reopened);
                                pos = 0;
                            }
                        }
                    }
                    Ok(n) => {
                        pos += n as u64;
                        let trimmed = line.trim_end_matches(&['\r', '\n'][..]).to_string();
                        if tx.send(Ok(trimmed)).await.is_err() {
                            break;
                        }
                    }
                    Err(e) => {
                        let _ = tx.send(Err(e)).await;
                        break;
                    }
                }
            }
        });
        rx
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn absolute_host_command_is_not_treated_as_image() {
        let (img, cmd) = parse_run_args(
            Some("/bin/echo".to_string()),
            vec!["hello-phantom".to_string()],
        );
        assert_eq!(img, None);
        assert_eq!(cmd, vec!["/bin/echo", "hello-phantom"]);
    }
}
