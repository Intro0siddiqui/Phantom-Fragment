//! Optional Docker-compatible REST API (`--features docker-api`).
//!
//! Serves a single shared `hyper` HTTP/1.1 router over two daemonless transports:
//! - `--stdio` (and `phantom system dial-stdio` for `DOCKER_HOST=ssh://user@host`)
//! - `--socket <path> --idle-timeout <secs>` (auto-exits to 0 MB RSS when idle)

use anyhow::{Context, Result};
use http::{HeaderValue, Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::{Bytes, Incoming};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::convert::Infallible;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::UnixListener;
use tokio::sync::Notify;

use crate::commands::CommandContext;
use crate::commands::images::{remove_cached_image, validate_image_name};
use crate::commands::session::{self, SessionCreateOptions};
use crate::session::{SessionLaunchSpec, SessionMeta, SessionState, SessionStore, session_is_alive};

const DOCKER_API_VERSION: &str = "1.45";
const DOCKER_MIN_API_VERSION: &str = "1.41";

#[derive(clap::Args, Clone, Debug)]
pub struct ApiArgs {
    /// Serve HTTP/1.1 over stdin/stdout (zero socket, zero daemon)
    #[arg(long, conflicts_with = "socket")]
    pub stdio: bool,
    /// Serve HTTP/1.1 over a Unix domain socket (mode 0o600)
    #[arg(long)]
    pub socket: Option<PathBuf>,
    /// Exit automatically after this many idle seconds in --socket mode (0 = never exit)
    #[arg(long, default_value_t = 5)]
    pub idle_timeout: u64,
}

#[derive(clap::Subcommand, Clone, Debug)]
pub enum SystemCommands {
    /// Proxy Docker HTTP/1.1 API over stdin/stdout (for `ssh://` clients)
    DialStdio,
}

#[derive(Clone)]
pub struct ApiState {
    pub store: SessionStore,
    pub rootfs_dir: PathBuf,
}

impl ApiState {
    pub fn from_context(ctx: &CommandContext<'_>) -> Self {
        Self {
            store: SessionStore::new(),
            rootfs_dir: ctx.paths.rootfs(),
        }
    }
}

pub async fn exec(ctx: CommandContext<'_>, args: ApiArgs) -> Result<()> {
    let state = Arc::new(ApiState::from_context(&ctx));
    if !args.stdio
        && let Some(sock) = args.socket
    {
        serve_socket(state, &sock, Duration::from_secs(args.idle_timeout)).await
    } else {
        serve_stdio(state).await
    }
}

pub async fn exec_system(ctx: CommandContext<'_>, cmd: SystemCommands) -> Result<()> {
    let state = Arc::new(ApiState::from_context(&ctx));
    match cmd {
        SystemCommands::DialStdio => serve_stdio(state).await,
    }
}

struct StdioDuplex {
    stdin: tokio::io::Stdin,
    stdout: tokio::io::Stdout,
}

impl AsyncRead for StdioDuplex {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stdin).poll_read(cx, buf)
    }
}

impl AsyncWrite for StdioDuplex {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.stdout).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stdout).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stdout).poll_shutdown(cx)
    }
}

/// Serve Docker HTTP/1.1 requests over `stdin`/`stdout` until EOF.
pub async fn serve_stdio(state: Arc<ApiState>) -> Result<()> {
    let io = TokioIo::new(StdioDuplex {
        stdin: tokio::io::stdin(),
        stdout: tokio::io::stdout(),
    });
    let svc = service_fn(move |req| {
        let st = Arc::clone(&state);
        async move { handle_hyper_request(st, req).await }
    });
    http1::Builder::new()
        .keep_alive(true)
        .serve_connection(io, svc)
        .await
        .map_err(|e| anyhow::anyhow!("stdio HTTP/1.1 connection error: {e}"))
}

/// Serve Docker HTTP/1.1 requests over a `0o600` Unix domain socket, exiting
/// automatically once no connections are active for `idle_timeout`.
pub async fn serve_socket(
    state: Arc<ApiState>,
    socket_path: &Path,
    idle_timeout: Duration,
) -> Result<()> {
    if let Some(parent) = socket_path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("failed to create socket dir {}", parent.display()))?;
    }
    if socket_path.exists() {
        std::fs::remove_file(socket_path)
            .with_context(|| format!("failed to remove stale socket {}", socket_path.display()))?;
    }

    let listener = UnixListener::bind(socket_path)
        .with_context(|| format!("failed to bind Unix socket {}", socket_path.display()))?;
    std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o600))
        .with_context(|| format!("failed to chmod 0600 {}", socket_path.display()))?;

    let active = Arc::new(AtomicUsize::new(0));
    let done = Arc::new(Notify::new());
    let mut last_activity = Instant::now();
    let enforce_idle = !idle_timeout.is_zero();

    loop {
        let accept_fut = listener.accept();
        if enforce_idle && active.load(Ordering::SeqCst) == 0 {
            let elapsed = last_activity.elapsed();
            let remaining = idle_timeout.saturating_sub(elapsed);
            if remaining.is_zero() {
                break;
            }
            tokio::select! {
                res = accept_fut => {
                    match res {
                        Ok((stream, _)) => {
                            last_activity = Instant::now();
                            spawn_socket_conn(stream, Arc::clone(&state), Arc::clone(&active), Arc::clone(&done));
                        }
                        Err(_) => break,
                    }
                }
                _ = tokio::time::sleep(remaining) => {
                    if active.load(Ordering::SeqCst) == 0 {
                        break;
                    }
                }
            }
        } else {
            tokio::select! {
                res = accept_fut => {
                    match res {
                        Ok((stream, _)) => {
                            last_activity = Instant::now();
                            spawn_socket_conn(stream, Arc::clone(&state), Arc::clone(&active), Arc::clone(&done));
                        }
                        Err(_) => break,
                    }
                }
                _ = done.notified() => {
                    last_activity = Instant::now();
                }
            }
        }
    }

    let _ = std::fs::remove_file(socket_path);
    Ok(())
}

fn spawn_socket_conn(
    stream: tokio::net::UnixStream,
    state: Arc<ApiState>,
    active: Arc<AtomicUsize>,
    done: Arc<Notify>,
) {
    active.fetch_add(1, Ordering::SeqCst);
    tokio::spawn(async move {
        let io = TokioIo::new(stream);
        let svc = service_fn(move |req| {
            let st = Arc::clone(&state);
            async move { handle_hyper_request(st, req).await }
        });
        let _ = http1::Builder::new()
            .keep_alive(true)
            .serve_connection(io, svc)
            .await;
        active.fetch_sub(1, Ordering::SeqCst);
        done.notify_one();
    });
}

async fn handle_hyper_request(
    state: Arc<ApiState>,
    req: Request<Incoming>,
) -> Result<Response<Full<Bytes>>, Infallible> {
    let method = req.method().clone();
    let uri = req.uri().clone();
    let body = match req.into_body().collect().await {
        Ok(collected) => collected.to_bytes(),
        Err(e) => {
            return Ok(json_error(
                StatusCode::BAD_REQUEST,
                &format!("failed to read request body: {e}"),
            ));
        }
    };
    Ok(route_request(&state, &method, uri.path(), uri.query(), &body))
}

/// Strip an optional `/vX.YY` Docker API version prefix from a request path.
pub(crate) fn strip_api_version(path: &str) -> &str {
    if let Some(rest) = path.strip_prefix("/v")
        && let Some(slash) = rest.find('/')
    {
        let ver = &rest[..slash];
        if !ver.is_empty() && ver.chars().all(|c| c.is_ascii_digit() || c == '.') {
            return &rest[slash..];
        }
    }
    path
}

fn parse_query(query: Option<&str>) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let Some(q) = query else { return map };
    for pair in q.split('&') {
        if pair.is_empty() {
            continue;
        }
        if let Some((k, v)) = pair.split_once('=') {
            map.insert(k.to_string(), percent_decode(v));
        } else {
            map.insert(pair.to_string(), String::new());
        }
    }
    map
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(h), Some(l)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((h << 4) | l);
            i += 3;
            continue;
        }
        if bytes[i] == b'+' {
            out.push(b' ');
        } else {
            out.push(bytes[i]);
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn is_truthy(v: Option<&String>) -> bool {
    matches!(
        v.map(|s| s.to_ascii_lowercase()).as_deref(),
        Some("1") | Some("true") | Some("yes")
    )
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn with_docker_headers(mut resp: Response<Full<Bytes>>) -> Response<Full<Bytes>> {
    let h = resp.headers_mut();
    h.insert("Api-Version", HeaderValue::from_static(DOCKER_API_VERSION));
    h.insert("OSType", HeaderValue::from_static("linux"));
    h.insert("Server", HeaderValue::from_static("Phantom-Fragment"));
    resp
}

fn json_response<T: Serialize>(status: StatusCode, payload: &T) -> Response<Full<Bytes>> {
    let body = serde_json::to_vec(payload).unwrap_or_else(|_| b"{}".to_vec());
    let resp = Response::builder()
        .status(status)
        .header("Content-Type", "application/json")
        .body(Full::new(Bytes::from(body)))
        .expect("build json response");
    with_docker_headers(resp)
}

fn json_error(status: StatusCode, msg: &str) -> Response<Full<Bytes>> {
    #[derive(Serialize)]
    struct ErrBody<'a> {
        message: &'a str,
    }
    json_response(status, &ErrBody { message: msg })
}

fn text_response(status: StatusCode, text: &'static str) -> Response<Full<Bytes>> {
    let resp = Response::builder()
        .status(status)
        .header("Content-Type", "text/plain; charset=utf-8")
        .body(Full::new(Bytes::from_static(text.as_bytes())))
        .expect("build text response");
    with_docker_headers(resp)
}

fn empty_response(status: StatusCode) -> Response<Full<Bytes>> {
    let resp = Response::builder()
        .status(status)
        .body(Full::new(Bytes::new()))
        .expect("build empty response");
    with_docker_headers(resp)
}

fn docker_arch() -> &'static str {
    match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => other,
    }
}

fn dir_size_bytes(path: &Path) -> u64 {
    let mut total = 0u64;
    let Ok(entries) = std::fs::read_dir(path) else {
        return 0;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if meta.is_file() {
            total = total.saturating_add(meta.len());
        } else if meta.is_dir() {
            total = total.saturating_add(dir_size_bytes(&p));
        }
    }
    total
}

/// Read all session metadata records without reaping `Dead` (created/exited) containers.
fn list_sessions_raw(store: &SessionStore) -> Vec<SessionMeta> {
    let Ok(entries) = std::fs::read_dir(store.dir()) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let Some(name) = path.file_stem().and_then(|n| n.to_str()) else {
            continue;
        };
        if let Ok(Some(meta)) = store.load(name) {
            out.push(meta);
        }
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

fn list_cached_images(rootfs_dir: &Path) -> Vec<String> {
    let Ok(entries) = std::fs::read_dir(rootfs_dir) else {
        return Vec::new();
    };
    let mut names = Vec::new();
    for entry in entries.flatten() {
        if let Ok(ft) = entry.file_type()
            && ft.is_dir()
            && let Some(name) = entry.file_name().to_str()
            && !name.starts_with('.')
        {
            names.push(name.to_string());
        }
    }
    names.sort();
    names
}

fn image_summary_json(rootfs_dir: &Path, name: &str) -> serde_json::Value {
    let path = rootfs_dir.join(name);
    let size = dir_size_bytes(&path);
    let created = std::fs::metadata(&path)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let tag = if name.contains(':') {
        name.to_string()
    } else {
        format!("{name}:latest")
    };
    serde_json::json!({
        "Id": format!("phantom-image:{name}"),
        "RepoTags": [tag],
        "Created": created,
        "Size": size,
        "VirtualSize": size,
        "SharedSize": -1,
        "Containers": -1,
        "Labels": {},
    })
}

fn container_summary_json(meta: &SessionMeta) -> serde_json::Value {
    let alive = session_is_alive(meta);
    let state = if alive {
        match meta.state {
            SessionState::Frozen => "paused",
            _ => "running",
        }
    } else {
        "exited"
    };
    let cmd = meta
        .launch_spec
        .as_ref()
        .map(|s| {
            let mut parts = vec![s.command.clone()];
            parts.extend(s.args.clone());
            parts.join(" ")
        })
        .unwrap_or_default();
    serde_json::json!({
        "Id": meta.name,
        "Names": [format!("/{}", meta.name)],
        "Image": meta.image,
        "Command": cmd,
        "Created": meta.created_at,
        "State": state,
        "Status": if alive { "Up" } else { "Exited" },
        "Labels": {},
    })
}

fn container_inspect_json(meta: &SessionMeta) -> serde_json::Value {
    let alive = session_is_alive(meta);
    let status = if alive {
        match meta.state {
            SessionState::Frozen => "paused",
            _ => "running",
        }
    } else {
        "exited"
    };
    serde_json::json!({
        "Id": meta.name,
        "Name": format!("/{}", meta.name),
        "Created": meta.created_at,
        "Image": meta.image,
        "State": {
            "Status": status,
            "Running": alive,
            "Paused": meta.state == SessionState::Frozen,
            "Pid": meta.command_pid,
            "ExitCode": meta.exit_code.unwrap_or(0),
        },
        "Config": {
            "Image": meta.image,
            "Tty": meta.pty,
            "Cmd": meta.launch_spec.as_ref().map(|s| {
                let mut v = vec![s.command.clone()];
                v.extend(s.args.clone());
                v
            }).unwrap_or_default(),
            "Env": meta.launch_spec.as_ref().map(|s| {
                s.env.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>()
            }).unwrap_or_default(),
            "WorkingDir": meta.launch_spec.as_ref().and_then(|s| s.cwd.clone()).unwrap_or_default(),
            "User": meta.launch_spec.as_ref().and_then(|s| s.user.clone()).unwrap_or_default(),
        },
    })
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct CreateContainerRequest {
    image: String,
    #[serde(default)]
    cmd: Option<Vec<String>>,
    #[serde(default)]
    env: Option<Vec<String>>,
    #[serde(default)]
    working_dir: Option<String>,
    #[serde(default)]
    user: Option<String>,
    #[serde(default)]
    tty: bool,
}

fn generate_container_name() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("pf-{:x}", nanos & 0xffff_ffff_ffff)
}

/// Pure routing entrypoint shared by `--stdio`, `dial-stdio`, `--socket`, and unit tests.
pub(crate) fn route_request(
    state: &ApiState,
    method: &Method,
    raw_path: &str,
    raw_query: Option<&str>,
    body: &[u8],
) -> Response<Full<Bytes>> {
    let path = strip_api_version(raw_path);
    let query = parse_query(raw_query);

    // ── Metadata ──
    if method == Method::GET && path == "/_ping" {
        return text_response(StatusCode::OK, "OK");
    }
    if method == Method::GET && path == "/version" {
        return json_response(
            StatusCode::OK,
            &serde_json::json!({
                "Version": env!("CARGO_PKG_VERSION"),
                "ApiVersion": DOCKER_API_VERSION,
                "MinAPIVersion": DOCKER_MIN_API_VERSION,
                "Os": "linux",
                "Arch": docker_arch(),
                "Platform": { "Name": "Phantom Fragment" },
            }),
        );
    }
    if method == Method::GET && path == "/info" {
        let sessions = list_sessions_raw(&state.store);
        let running = sessions.iter().filter(|m| session_is_alive(m)).count();
        let stopped = sessions.len().saturating_sub(running);
        let images = list_cached_images(&state.rootfs_dir).len();
        return json_response(
            StatusCode::OK,
            &serde_json::json!({
                "ID": "phantom-fragment",
                "Containers": sessions.len(),
                "ContainersRunning": running,
                "ContainersPaused": 0,
                "ContainersStopped": stopped,
                "Images": images,
                "ServerVersion": env!("CARGO_PKG_VERSION"),
                "OperatingSystem": "Linux",
                "OSType": "linux",
                "Architecture": docker_arch(),
                "Name": "phantom",
            }),
        );
    }

    // ── Images ──
    if method == Method::GET && path == "/images/json" {
        let items: Vec<_> = list_cached_images(&state.rootfs_dir)
            .into_iter()
            .map(|n| image_summary_json(&state.rootfs_dir, &n))
            .collect();
        return json_response(StatusCode::OK, &items);
    }
    if method == Method::POST && path == "/images/create" {
        let Some(from_image) = query.get("fromImage").map(String::as_str) else {
            return json_error(StatusCode::BAD_REQUEST, "missing fromImage query parameter");
        };
        let full = match query.get("tag").filter(|t| !t.is_empty()) {
            Some(tag) if !from_image.contains(':') => format!("{from_image}:{tag}"),
            _ => from_image.to_string(),
        };
        if let Err(e) = validate_image_name(&full) {
            return json_error(StatusCode::BAD_REQUEST, &format!("invalid image name: {e}"));
        }
        let status = if state.rootfs_dir.join(&full).is_dir() {
            "Image is up to date"
        } else {
            "Image pull requested via phantom pull"
        };
        let line = serde_json::json!({ "status": status, "id": full });
        let resp = Response::builder()
            .status(StatusCode::OK)
            .header("Content-Type", "application/json")
            .body(Full::new(Bytes::from(format!("{line}\n"))))
            .expect("build image create response");
        return with_docker_headers(resp);
    }
    if let Some(rest) = path.strip_prefix("/images/") {
        if method == Method::GET
            && let Some(name) = rest.strip_suffix("/json")
        {
            let decoded = percent_decode(name);
            if validate_image_name(&decoded).is_err() {
                return json_error(StatusCode::BAD_REQUEST, "invalid image name");
            }
            if !state.rootfs_dir.join(&decoded).is_dir() {
                return json_error(StatusCode::NOT_FOUND, &format!("No such image: {decoded}"));
            }
            return json_response(StatusCode::OK, &image_summary_json(&state.rootfs_dir, &decoded));
        }
        if method == Method::DELETE && !rest.contains('/') {
            let decoded = percent_decode(rest);
            if validate_image_name(&decoded).is_err() {
                return json_error(StatusCode::BAD_REQUEST, "invalid image name");
            }
            return match remove_cached_image(&state.rootfs_dir, &decoded) {
                Ok(_) => json_response(
                    StatusCode::OK,
                    &serde_json::json!([{ "Deleted": decoded }]),
                ),
                Err(e) => {
                    let msg = format!("{e}");
                    let code = if msg.to_lowercase().contains("not found") {
                        StatusCode::NOT_FOUND
                    } else {
                        StatusCode::INTERNAL_SERVER_ERROR
                    };
                    json_error(code, &msg)
                }
            };
        }
    }

    // ── Containers ──
    if method == Method::GET && path == "/containers/json" {
        let show_all = is_truthy(query.get("all"));
        let items: Vec<_> = list_sessions_raw(&state.store)
            .into_iter()
            .filter(|m| show_all || session_is_alive(m))
            .map(|m| container_summary_json(&m))
            .collect();
        return json_response(StatusCode::OK, &items);
    }
    if method == Method::POST && path == "/containers/create" {
        let req: CreateContainerRequest = match serde_json::from_slice(body) {
            Ok(r) => r,
            Err(e) => {
                return json_error(StatusCode::BAD_REQUEST, &format!("invalid JSON body: {e}"));
            }
        };
        if let Err(e) = validate_image_name(&req.image) {
            return json_error(StatusCode::BAD_REQUEST, &format!("invalid image name: {e}"));
        }
        let name = query
            .get("name")
            .filter(|n| !n.is_empty())
            .cloned()
            .unwrap_or_else(generate_container_name);
        if SessionStore::validate_name(&name).is_err() {
            return json_error(
                StatusCode::BAD_REQUEST,
                &format!("invalid container name: {name}"),
            );
        }
        if matches!(state.store.load(&name), Ok(Some(_))) {
            return json_error(
                StatusCode::CONFLICT,
                &format!("container name '{name}' is already in use"),
            );
        }

        let mut env_map = HashMap::new();
        for entry in req.env.unwrap_or_default() {
            if let Some((k, v)) = entry.split_once('=') {
                env_map.insert(k.to_string(), v.to_string());
            }
        }
        let cmd_vec = req.cmd.unwrap_or_else(|| vec!["/bin/sh".to_string()]);
        let (command, args) = match cmd_vec.split_first() {
            Some((c, rest)) => (c.clone(), rest.to_vec()),
            None => ("/bin/sh".to_string(), Vec::new()),
        };

        let meta = SessionMeta {
            name: name.clone(),
            image: req.image,
            profile: None,
            daemon_pid: 0,
            command_pid: 0,
            socket: PathBuf::new(),
            pty: req.tty,
            state: SessionState::Dead,
            created_at: now_unix(),
            last_attached: 0,
            exit_code: None,
            freeze_after: None,
            checkpoint_dir: None,
            cap_add: Vec::new(),
            volumes: Vec::new(),
            ports: Vec::new(),
            healthcheck: None,
            restart_policy: crate::healthcheck::RestartPolicy::No,
            restart_count: 0,
            launch_spec: Some(SessionLaunchSpec {
                command,
                args,
                env: env_map,
                cwd: req.working_dir,
                user: req.user,
                network: None,
                memory_mb: None,
                cpu_count: None,
            }),
            stop_requested: false,
            last_started_at: 0,
        };

        let lock = match state.store.lock(&name) {
            Ok(l) => l,
            Err(e) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e}")),
        };
        if let Err(e) = state.store.save_locked(&meta) {
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e}"));
        }
        drop(lock);

        return json_response(
            StatusCode::CREATED,
            &serde_json::json!({ "Id": name, "Warnings": [] }),
        );
    }

    if let Some(rest) = path.strip_prefix("/containers/") {
        if method == Method::GET
            && let Some(id) = rest.strip_suffix("/json")
        {
            let id = percent_decode(id);
            return match state.store.load(&id) {
                Ok(Some(meta)) => json_response(StatusCode::OK, &container_inspect_json(&meta)),
                Ok(None) => json_error(StatusCode::NOT_FOUND, &format!("No such container: {id}")),
                Err(e) => json_error(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e}")),
            };
        }
        if method == Method::POST
            && let Some(id) = rest.strip_suffix("/start")
        {
            let id = percent_decode(id);
            let meta = match state.store.load(&id) {
                Ok(Some(m)) => m,
                Ok(None) => {
                    return json_error(StatusCode::NOT_FOUND, &format!("No such container: {id}"));
                }
                Err(e) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e}")),
            };
            if session_is_alive(&meta) {
                return empty_response(StatusCode::NOT_MODIFIED);
            }
            let Some(spec) = meta.launch_spec.as_ref() else {
                return json_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "container is missing launch specification",
                );
            };
            let cmd_args: Vec<String> = std::iter::once(spec.command.clone())
                .chain(spec.args.clone())
                .collect();
            let opts = SessionCreateOptions {
                image: &meta.image,
                cmd: &cmd_args,
                name: &meta.name,
                profile: meta.profile.as_deref().unwrap_or("sandbox"),
                freeze_after: meta.freeze_after,
                detach: true,
                restart: meta.restart_policy,
                env: &spec.env,
                healthcheck: meta.healthcheck.as_ref(),
                volumes: &[],
                cap_add: &meta.cap_add,
                ports: &[],
            };
            return match session::create_with_options(&opts) {
                Ok(()) => empty_response(StatusCode::NO_CONTENT),
                Err(e) => json_error(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e}")),
            };
        }
        if method == Method::POST
            && let Some(id) = rest.strip_suffix("/stop")
        {
            let id = percent_decode(id);
            let meta = match state.store.load(&id) {
                Ok(Some(m)) => m,
                Ok(None) => {
                    return json_error(StatusCode::NOT_FOUND, &format!("No such container: {id}"));
                }
                Err(e) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e}")),
            };
            if !session_is_alive(&meta) {
                return empty_response(StatusCode::NOT_MODIFIED);
            }
            let _ = SessionStore::mark_stop_requested(&id);
            return match session::kill(&id) {
                Ok(()) => empty_response(StatusCode::NO_CONTENT),
                Err(e) => json_error(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e}")),
            };
        }
        if method == Method::POST
            && let Some(id) = rest.strip_suffix("/kill")
        {
            let id = percent_decode(id);
            match state.store.load(&id) {
                Ok(Some(_)) => {}
                Ok(None) => {
                    return json_error(StatusCode::NOT_FOUND, &format!("No such container: {id}"));
                }
                Err(e) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e}")),
            };
            let _ = SessionStore::mark_stop_requested(&id);
            return match session::kill(&id) {
                Ok(()) => empty_response(StatusCode::NO_CONTENT),
                Err(e) => json_error(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e}")),
            };
        }
        if method == Method::POST
            && let Some(id) = rest.strip_suffix("/wait")
        {
            let id = percent_decode(id);
            let meta = match state.store.load(&id) {
                Ok(Some(m)) => m,
                Ok(None) => {
                    return json_error(StatusCode::NOT_FOUND, &format!("No such container: {id}"));
                }
                Err(e) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e}")),
            };
            return json_response(
                StatusCode::OK,
                &serde_json::json!({
                    "StatusCode": meta.exit_code.unwrap_or(0),
                    "Error": serde_json::Value::Null,
                }),
            );
        }
        if method == Method::DELETE && !rest.contains('/') {
            let id = percent_decode(rest);
            let force = is_truthy(query.get("force"));
            let meta = match state.store.load(&id) {
                Ok(Some(m)) => m,
                Ok(None) => {
                    return json_error(StatusCode::NOT_FOUND, &format!("No such container: {id}"));
                }
                Err(e) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e}")),
            };
            if session_is_alive(&meta) {
                if !force {
                    return json_error(
                        StatusCode::CONFLICT,
                        "cannot remove a running container; stop it first or pass force=1",
                    );
                }
                let _ = SessionStore::mark_stop_requested(&id);
                let _ = session::kill(&id);
            }
            return match state.store.remove(&id) {
                Ok(()) => empty_response(StatusCode::NO_CONTENT),
                Err(e) => json_error(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e}")),
            };
        }
    }

    json_error(
        StatusCode::NOT_FOUND,
        &format!("page not found: {method} {raw_path}"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_state() -> (tempfile::TempDir, ApiState) {
        let dir = tempfile::tempdir().expect("tempdir");
        let sessions = dir.path().join("sessions");
        let rootfs = dir.path().join("rootfs");
        std::fs::create_dir_all(&sessions).unwrap();
        std::fs::create_dir_all(&rootfs).unwrap();
        let state = ApiState {
            store: SessionStore::with_dir(sessions),
            rootfs_dir: rootfs,
        };
        (dir, state)
    }

    async fn body_bytes(resp: Response<Full<Bytes>>) -> Bytes {
        resp.into_body().collect().await.unwrap().to_bytes()
    }

    #[test]
    fn strip_api_version_handles_versioned_and_unversioned_paths() {
        assert_eq!(strip_api_version("/v1.45/_ping"), "/_ping");
        assert_eq!(strip_api_version("/v1.41/containers/json"), "/containers/json");
        assert_eq!(strip_api_version("/_ping"), "/_ping");
        assert_eq!(strip_api_version("/version"), "/version");
        assert_eq!(strip_api_version("/vabc/_ping"), "/vabc/_ping");
    }

    #[tokio::test]
    async fn ping_version_and_info_endpoints() {
        let (_tmp, state) = test_state();

        let ping = route_request(&state, &Method::GET, "/v1.45/_ping", None, &[]);
        assert_eq!(ping.status(), StatusCode::OK);
        assert_eq!(ping.headers().get("Api-Version").unwrap(), DOCKER_API_VERSION);
        assert_eq!(&body_bytes(ping).await[..], b"OK");

        let ver = route_request(&state, &Method::GET, "/version", None, &[]);
        assert_eq!(ver.status(), StatusCode::OK);
        let vj: serde_json::Value = serde_json::from_slice(&body_bytes(ver).await).unwrap();
        assert_eq!(vj["ApiVersion"], DOCKER_API_VERSION);
        assert_eq!(vj["Os"], "linux");

        let info = route_request(&state, &Method::GET, "/info", None, &[]);
        assert_eq!(info.status(), StatusCode::OK);
        let ij: serde_json::Value = serde_json::from_slice(&body_bytes(info).await).unwrap();
        assert_eq!(ij["Containers"], 0);
        assert_eq!(ij["Images"], 0);
    }

    #[tokio::test]
    async fn images_list_inspect_and_delete_roundtrip() {
        let (_tmp, state) = test_state();
        let img_dir = state.rootfs_dir.join("alpine");
        std::fs::create_dir_all(&img_dir).unwrap();
        std::fs::write(img_dir.join("marker"), b"hello").unwrap();

        let list = route_request(&state, &Method::GET, "/images/json", None, &[]);
        assert_eq!(list.status(), StatusCode::OK);
        let lj: serde_json::Value = serde_json::from_slice(&body_bytes(list).await).unwrap();
        assert_eq!(lj.as_array().unwrap().len(), 1);
        assert_eq!(lj[0]["RepoTags"][0], "alpine:latest");

        let insp = route_request(&state, &Method::GET, "/images/alpine/json", None, &[]);
        assert_eq!(insp.status(), StatusCode::OK);

        let del = route_request(&state, &Method::DELETE, "/images/alpine", None, &[]);
        assert_eq!(del.status(), StatusCode::OK);
        assert!(!img_dir.exists());

        let missing = route_request(&state, &Method::GET, "/images/alpine/json", None, &[]);
        assert_eq!(missing.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn container_create_list_inspect_delete_lifecycle() {
        let (_tmp, state) = test_state();
        let payload = serde_json::json!({
            "Image": "alpine",
            "Cmd": ["sh", "-c", "echo hi"],
            "Env": ["FOO=bar"],
            "WorkingDir": "/app",
        });
        let create = route_request(
            &state,
            &Method::POST,
            "/v1.45/containers/create",
            Some("name=demo"),
            &serde_json::to_vec(&payload).unwrap(),
        );
        assert_eq!(create.status(), StatusCode::CREATED);
        let cj: serde_json::Value = serde_json::from_slice(&body_bytes(create).await).unwrap();
        assert_eq!(cj["Id"], "demo");

        let dup = route_request(
            &state,
            &Method::POST,
            "/containers/create",
            Some("name=demo"),
            &serde_json::to_vec(&payload).unwrap(),
        );
        assert_eq!(dup.status(), StatusCode::CONFLICT);

        // Not running yet: default list is empty, all=1 includes it.
        let running = route_request(&state, &Method::GET, "/containers/json", None, &[]);
        let rj: serde_json::Value = serde_json::from_slice(&body_bytes(running).await).unwrap();
        assert_eq!(rj.as_array().unwrap().len(), 0);

        let all = route_request(&state, &Method::GET, "/containers/json", Some("all=1"), &[]);
        let aj: serde_json::Value = serde_json::from_slice(&body_bytes(all).await).unwrap();
        assert_eq!(aj.as_array().unwrap().len(), 1);
        assert_eq!(aj[0]["Id"], "demo");

        let insp = route_request(&state, &Method::GET, "/containers/demo/json", None, &[]);
        assert_eq!(insp.status(), StatusCode::OK);
        let ij: serde_json::Value = serde_json::from_slice(&body_bytes(insp).await).unwrap();
        assert_eq!(ij["Config"]["WorkingDir"], "/app");

        let wait = route_request(&state, &Method::POST, "/containers/demo/wait", None, &[]);
        assert_eq!(wait.status(), StatusCode::OK);

        let del = route_request(&state, &Method::DELETE, "/containers/demo", None, &[]);
        assert_eq!(del.status(), StatusCode::NO_CONTENT);

        let gone = route_request(&state, &Method::GET, "/containers/demo/json", None, &[]);
        assert_eq!(gone.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn socket_server_handles_request_and_exits_on_idle() {
        let (tmp, state) = test_state();
        let sock_path = tmp.path().join("phantom.sock");
        let server_sock = sock_path.clone();
        let server_state = Arc::new(state);

        let handle = tokio::spawn(async move {
            serve_socket(server_state, &server_sock, Duration::from_millis(250)).await
        });

        for _ in 0..50 {
            if sock_path.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(sock_path.exists(), "socket was not created");
        let mode = std::fs::metadata(&sock_path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);

        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut stream = tokio::net::UnixStream::connect(&sock_path).await.unwrap();
        stream
            .write_all(b"GET /_ping HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut buf = String::new();
        stream.read_to_string(&mut buf).await.unwrap();
        assert!(buf.starts_with("HTTP/1.1 200 OK"), "unexpected response: {buf}");
        assert!(buf.ends_with("OK"), "unexpected body: {buf}");

        // Server should exit cleanly after idle timeout and remove the socket.
        tokio::time::timeout(Duration::from_secs(2), handle)
            .await
            .expect("server did not exit on idle")
            .expect("server task panicked")
            .expect("server returned error");
        assert!(!sock_path.exists(), "socket was not cleaned up");
    }

    #[test]
    fn cli_parses_api_and_system_dial_stdio() {
        use clap::Parser;
        let cli = crate::Cli::try_parse_from([
            "phantom",
            "api",
            "--socket",
            "/tmp/phantom.sock",
            "--idle-timeout",
            "7",
        ])
        .expect("parse api --socket");
        match cli.command {
            crate::Commands::Api(args) => {
                assert!(!args.stdio);
                assert_eq!(args.socket, Some(PathBuf::from("/tmp/phantom.sock")));
                assert_eq!(args.idle_timeout, 7);
            }
            _ => panic!("expected Commands::Api"),
        }

        let cli2 = crate::Cli::try_parse_from(["phantom", "system", "dial-stdio"])
            .expect("parse system dial-stdio");
        match cli2.command {
            crate::Commands::System {
                command: SystemCommands::DialStdio,
            } => {}
            _ => panic!("expected Commands::System::DialStdio"),
        }
    }
}
