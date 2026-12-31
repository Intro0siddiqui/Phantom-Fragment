//! Optional Docker-compatible REST API (`--features docker-api`).
//!
//! Serves a single shared `hyper` HTTP/1.1 router over two daemonless transports:
//! - `--stdio` (and `phantom system dial-stdio` for `DOCKER_HOST=ssh://user@host`)
//! - `--socket <path> --idle-timeout <secs>` (auto-exits to 0 MB RSS when idle)

use anyhow::{Context, Result};
use http::{HeaderValue, Method, Request, Response, StatusCode};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full, Limited, StreamBody};
use hyper::body::Frame;
use hyper::body::{Bytes, Incoming};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::convert::Infallible;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::UnixListener;
use tokio::sync::{Notify, broadcast, mpsc};
use tokio_stream::wrappers::ReceiverStream;

type ApiBody = BoxBody<Bytes, Infallible>;

use crate::commands::CommandContext;
use crate::commands::images::{remove_cached_image, validate_image_name};
use crate::commands::session::{self, SessionCreateOptions};
use crate::io_utils::{get_log_path, strip_timestamp, tail_file};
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

const MAX_BUFFERED_EVENTS: usize = 128;
const MAX_EXEC_RECORDS: usize = 1024;

static EVENT_SEQ: AtomicU64 = AtomicU64::new(1);
static EXEC_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DockerEvent {
    #[serde(rename = "Type")]
    pub event_type: String,
    #[serde(rename = "Action")]
    pub action: String,
    #[serde(rename = "Actor")]
    pub actor: serde_json::Value,
    pub time: u64,
    #[serde(rename = "timeNano")]
    pub time_nano: u64,
    #[serde(skip)]
    pub seq: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecRecord {
    pub id: String,
    pub container_id: String,
    pub cmd: Vec<String>,
    pub env: Vec<String>,
    pub working_dir: String,
    pub user: String,
    pub tty: bool,
    pub attach_stdout: bool,
    pub attach_stderr: bool,
    pub running: bool,
    pub exit_code: Option<i32>,
    #[serde(default)]
    pub created_seq: u64,
}

#[derive(Clone)]
pub struct ApiState {
    pub store: SessionStore,
    pub rootfs_dir: PathBuf,
    pub volumes_dir: PathBuf,
    pub networks_dir: PathBuf,
    /// Optional override for container log directory (defaults to `io_utils::get_log_path`).
    pub logs_dir: Option<PathBuf>,
    pub events: Arc<Mutex<VecDeque<DockerEvent>>>,
    pub events_tx: broadcast::Sender<DockerEvent>,
    pub execs: Arc<Mutex<HashMap<String, ExecRecord>>>,
}

impl ApiState {
    pub fn from_context(ctx: &CommandContext<'_>) -> Self {
        let (events_tx, _) = broadcast::channel(MAX_BUFFERED_EVENTS);
        Self {
            store: SessionStore::new(),
            rootfs_dir: ctx.paths.rootfs(),
            volumes_dir: ctx.paths.volumes(),
            networks_dir: ctx.paths.networks(),
            logs_dir: None,
            events: Arc::new(Mutex::new(VecDeque::with_capacity(MAX_BUFFERED_EVENTS))),
            events_tx,
            execs: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn record_event(&self, event_type: &str, action: &str, id: &str) {
        let now_ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        if let Ok(mut buf) = self.events.lock() {
            let ev = DockerEvent {
                event_type: event_type.to_string(),
                action: action.to_string(),
                actor: serde_json::json!({ "ID": id, "Attributes": {} }),
                time: (now_ns / 1_000_000_000) as u64,
                time_nano: now_ns as u64,
                seq: EVENT_SEQ.fetch_add(1, Ordering::Relaxed),
            };
            if buf.len() >= MAX_BUFFERED_EVENTS {
                buf.pop_front();
            }
            buf.push_back(ev.clone());
            let _ = self.events_tx.send(ev);
        }
    }

    fn log_path_for(&self, id: &str) -> PathBuf {
        match &self.logs_dir {
            Some(dir) => dir.join(format!("{id}.log")),
            None => get_log_path(id),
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

struct UmaskGuard {
    prev: libc::mode_t,
    _lock: std::sync::MutexGuard<'static, ()>,
}

impl UmaskGuard {
    fn new(mask: libc::mode_t) -> Self {
        static UMASK_LOCK: Mutex<()> = Mutex::new(());
        let lock = UMASK_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // SAFETY: `umask` only updates the process file-creation mask and cannot
        // fail; `UMASK_LOCK` serializes concurrent callers.
        let prev = unsafe { libc::umask(mask) };
        Self { prev, _lock: lock }
    }
}

impl Drop for UmaskGuard {
    fn drop(&mut self) {
        // SAFETY: Restores the previous mask while still holding `UMASK_LOCK`.
        unsafe { libc::umask(self.prev) };
    }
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

    let listener = {
        let _umask = UmaskGuard::new(0o077);
        UnixListener::bind(socket_path)
            .with_context(|| format!("failed to bind Unix socket {}", socket_path.display()))?
    };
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

fn box_full(resp: Response<Full<Bytes>>) -> Response<ApiBody> {
    resp.map(|b| b.boxed())
}

fn format_log_line(line: &str, show_timestamps: bool, pty: bool) -> Bytes {
    let formatted = if show_timestamps {
        format!("{line}\n")
    } else {
        format!("{}\n", strip_timestamp(line))
    };
    if pty {
        Bytes::from(formatted.into_bytes())
    } else {
        Bytes::from(encode_docker_frame(1, formatted.as_bytes()))
    }
}

const MAX_API_BODY_BYTES: usize = 4 * 1024 * 1024;

async fn read_body_limited<B>(
    body: B,
    limit: usize,
) -> std::result::Result<Bytes, (StatusCode, String)>
where
    B: hyper::body::Body,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    match Limited::new(body, limit).collect().await {
        Ok(collected) => Ok(collected.to_bytes()),
        Err(e) => {
            if e.is::<http_body_util::LengthLimitError>() {
                Err((
                    StatusCode::PAYLOAD_TOO_LARGE,
                    format!("request body exceeds limit of {limit} bytes"),
                ))
            } else {
                Err((
                    StatusCode::BAD_REQUEST,
                    format!("failed to read request body: {e}"),
                ))
            }
        }
    }
}

async fn handle_hyper_request(
    state: Arc<ApiState>,
    req: Request<Incoming>,
) -> Result<Response<ApiBody>, Infallible> {
    let method = req.method().clone();
    let uri = req.uri().clone();
    let body = match read_body_limited(req.into_body(), MAX_API_BODY_BYTES).await {
        Ok(bytes) => bytes,
        Err((status, msg)) => return Ok(box_full(json_error(status, &msg))),
    };
    let path = strip_api_version(uri.path());
    if method == Method::POST && path == "/images/create" {
        return Ok(box_full(handle_image_pull(&state, uri.query()).await));
    }
    if method == Method::GET && path == "/events" {
        return Ok(handle_events_stream(Arc::clone(&state), uri.query()).await);
    }
    if let Some(rest) = path.strip_prefix("/containers/") {
        if method == Method::GET
            && let Some(id) = rest.strip_suffix("/logs")
        {
            let query = parse_query(uri.query());
            if is_truthy(query.get("follow")) {
                let id = percent_decode(id);
                if SessionStore::validate_name(&id).is_err() {
                    return Ok(box_full(json_error(
                        StatusCode::BAD_REQUEST,
                        &format!("invalid container id: {id}"),
                    )));
                }
                return Ok(handle_logs_follow(Arc::clone(&state), id, query).await);
            }
        }
        if method == Method::POST
            && let Some(id) = rest.strip_suffix("/wait")
        {
            let id = percent_decode(id);
            if SessionStore::validate_name(&id).is_err() {
                return Ok(box_full(json_error(
                    StatusCode::BAD_REQUEST,
                    &format!("invalid container id: {id}"),
                )));
            }
            return Ok(box_full(handle_container_wait(&state, &id).await));
        }
    }
    if let Some(rest) = path.strip_prefix("/exec/")
        && method == Method::POST
        && let Some(id) = rest.strip_suffix("/start")
    {
        let id = percent_decode(id);
        return Ok(handle_exec_start(Arc::clone(&state), id, &body).await);
    }
    Ok(box_full(route_request(
        &state,
        &method,
        uri.path(),
        uri.query(),
        &body,
    )))
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct StartExecRequest {
    #[serde(default)]
    detach: bool,
}

async fn handle_exec_start(state: Arc<ApiState>, exec_id: String, body: &[u8]) -> Response<ApiBody> {
    let rec = match state.execs.lock() {
        Ok(map) => map.get(&exec_id).cloned(),
        Err(e) => {
            return box_full(json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("exec registry error: {e}"),
            ));
        }
    };
    let Some(rec) = rec else {
        return box_full(json_error(
            StatusCode::NOT_FOUND,
            &format!("No such exec instance: {exec_id}"),
        ));
    };

    let meta = match state.store.load(&rec.container_id) {
        Ok(Some(m)) => m,
        Ok(None) => {
            return box_full(json_error(
                StatusCode::NOT_FOUND,
                &format!("No such container: {}", rec.container_id),
            ));
        }
        Err(e) => {
            return box_full(json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("{e}"),
            ));
        }
    };
    if !session_is_alive(&meta) {
        return box_full(json_error(
            StatusCode::CONFLICT,
            &format!("Container {} is not running", rec.container_id),
        ));
    }

    let req: StartExecRequest = if body.is_empty() {
        StartExecRequest::default()
    } else {
        match serde_json::from_slice(body) {
            Ok(r) => r,
            Err(e) => {
                return box_full(json_error(
                    StatusCode::BAD_REQUEST,
                    &format!("invalid JSON body: {e}"),
                ));
            }
        }
    };

    let (command, args) = match rec.cmd.split_first() {
        Some((c, rest)) => (c.clone(), rest.to_vec()),
        None => {
            return box_full(json_error(
                StatusCode::BAD_REQUEST,
                "exec Cmd must not be empty",
            ));
        }
    };
    let mut env = HashMap::new();
    for entry in &rec.env {
        if let Some((k, v)) = entry.split_once('=') {
            env.insert(k.to_string(), v.to_string());
        }
    }

    let exec_req = crate::daemon::ExecRequest {
        command,
        args,
        env,
        cwd: if rec.working_dir.is_empty() {
            None
        } else {
            Some(rec.working_dir.clone())
        },
        hardware_profile: None,
        session: None,
        freeze_after: None,
        detach: req.detach,
    };

    if let Ok(mut map) = state.execs.lock()
        && let Some(entry) = map.get_mut(&exec_id)
    {
        entry.running = true;
        entry.exit_code = None;
    }

    let socket_path = meta.socket.clone();
    if req.detach {
        let res = tokio::task::spawn_blocking(move || {
            crate::daemon::exec_oneshot_headless(&socket_path, &exec_req, |_, _| true)
        })
        .await;
        return match res {
            Ok(Ok(resp)) => {
                if let Ok(mut map) = state.execs.lock()
                    && let Some(entry) = map.get_mut(&exec_id)
                {
                    entry.running = false;
                    entry.exit_code = Some(resp.exit_code);
                }
                box_full(empty_response(StatusCode::OK))
            }
            Ok(Err(e)) => {
                if let Ok(mut map) = state.execs.lock()
                    && let Some(entry) = map.get_mut(&exec_id)
                {
                    entry.running = false;
                    entry.exit_code = Some(1);
                }
                box_full(json_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &format!("{e}"),
                ))
            }
            Err(e) => box_full(json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("exec task join error: {e}"),
            )),
        };
    }

    let pty = rec.tty;
    let (tx, stream_rx) = mpsc::channel::<std::result::Result<Frame<Bytes>, Infallible>>(64);
    let state_clone = Arc::clone(&state);
    let eid = exec_id.clone();
    tokio::task::spawn_blocking(move || {
        let outcome =
            crate::daemon::exec_oneshot_headless(&socket_path, &exec_req, |stream_id, chunk| {
                let data = if pty {
                    Bytes::copy_from_slice(chunk)
                } else {
                    Bytes::from(encode_docker_frame(stream_id, chunk))
                };
                tx.blocking_send(Ok(Frame::data(data))).is_ok()
            });
        let code = match outcome {
            Ok(resp) => resp.exit_code,
            Err(e) => {
                let msg = format!("{e}\n");
                let data = if pty {
                    Bytes::from(msg.into_bytes())
                } else {
                    Bytes::from(encode_docker_frame(2, msg.as_bytes()))
                };
                let _ = tx.blocking_send(Ok(Frame::data(data)));
                1
            }
        };
        if let Ok(mut map) = state_clone.execs.lock()
            && let Some(entry) = map.get_mut(&eid)
        {
            entry.running = false;
            entry.exit_code = Some(code);
        }
    });

    let content_type = if pty {
        "application/vnd.docker.raw-stream"
    } else {
        "application/vnd.docker.multiplexed-stream"
    };
    let body = StreamBody::new(ReceiverStream::new(stream_rx)).boxed();
    let resp = Response::builder()
        .status(StatusCode::OK)
        .header("Content-Type", content_type)
        .body(body)
        .expect("build exec start stream response");
    with_docker_headers(resp)
}

async fn handle_events_stream(state: Arc<ApiState>, raw_query: Option<&str>) -> Response<ApiBody> {
    let query = parse_query(raw_query);
    let since = query.get("since").and_then(|v| v.parse::<u64>().ok());
    let until = query.get("until").and_then(|v| v.parse::<u64>().ok());

    // Subscribe before snapshotting the ring buffer so no events are lost in between.
    let mut rx = state.events_tx.subscribe();
    let mut replay: Vec<String> = Vec::new();
    let mut last_replay_seq = 0u64;
    if let Ok(buf) = state.events.lock() {
        for ev in buf.iter() {
            if let Some(s) = since
                && ev.time < s
            {
                continue;
            }
            if let Some(u) = until
                && ev.time > u
            {
                continue;
            }
            if ev.seq > last_replay_seq {
                last_replay_seq = ev.seq;
            }
            if let Ok(line) = serde_json::to_string(ev) {
                replay.push(format!("{line}\n"));
            }
        }
    }

    if let Some(u) = until
        && now_unix() >= u
    {
        let out = replay.concat();
        let resp = Response::builder()
            .status(StatusCode::OK)
            .header("Content-Type", "application/json")
            .body(Full::new(Bytes::from(out)))
            .expect("build bounded events response");
        return box_full(with_docker_headers(resp));
    }

    let (tx, stream_rx) = mpsc::channel::<std::result::Result<Frame<Bytes>, Infallible>>(64);
    tokio::spawn(async move {
        for line in replay {
            if tx.send(Ok(Frame::data(Bytes::from(line)))).await.is_err() {
                return;
            }
        }

        let until_sleep = until.map(|u| {
            let secs = u.saturating_sub(now_unix());
            tokio::time::sleep(Duration::from_secs(secs))
        });
        tokio::pin!(until_sleep);

        loop {
            tokio::select! {
                _ = async {
                    if let Some(sleep) = until_sleep.as_mut().as_pin_mut() {
                        sleep.await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => {
                    break;
                }
                msg = rx.recv() => {
                    match msg {
                        Ok(ev) => {
                            if ev.seq <= last_replay_seq {
                                continue;
                            }
                            last_replay_seq = ev.seq;
                            if let Some(s) = since && ev.time < s {
                                continue;
                            }
                            if let Some(u) = until && ev.time > u {
                                break;
                            }
                            if let Ok(line) = serde_json::to_string(&ev)
                                && tx.send(Ok(Frame::data(Bytes::from(format!("{line}\n"))))).await.is_err()
                            {
                                break;
                            }
                        }
                        Err(broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(broadcast::error::RecvError::Closed) => break,
                    }
                }
            }
        }
    });

    let body = StreamBody::new(ReceiverStream::new(stream_rx)).boxed();
    let resp = Response::builder()
        .status(StatusCode::OK)
        .header("Content-Type", "application/json")
        .body(body)
        .expect("build streaming events response");
    with_docker_headers(resp)
}

async fn handle_logs_follow(
    state: Arc<ApiState>,
    id: String,
    query: HashMap<String, String>,
) -> Response<ApiBody> {
    let meta = match state.store.load(&id) {
        Ok(Some(m)) => m,
        Ok(None) => {
            return box_full(json_error(
                StatusCode::NOT_FOUND,
                &format!("No such container: {id}"),
            ));
        }
        Err(e) => {
            return box_full(json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("{e}"),
            ));
        }
    };

    let include_stdout = query.get("stdout").is_none_or(|v| is_truthy(Some(v)));
    let include_stderr = query.get("stderr").is_none_or(|v| is_truthy(Some(v)));
    let show_timestamps = is_truthy(query.get("timestamps"));
    let tail_n = query
        .get("tail")
        .filter(|t| t.as_str() != "all")
        .and_then(|t| t.parse::<usize>().ok());
    let pty = meta.pty;
    let log_path = state.log_path_for(&id);

    let (tx, stream_rx) = mpsc::channel::<std::result::Result<Frame<Bytes>, Infallible>>(64);
    if include_stdout || include_stderr {
        tokio::spawn(async move {
            use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncSeekExt, BufReader};

            // Emit initial backlog from the same read offset we tail from so
            // concurrent appends are neither skipped nor duplicated.
            let mut pos = 0u64;
            let mut reader: Option<BufReader<tokio::fs::File>> = None;
            if let Ok(mut f) = tokio::fs::File::open(&log_path).await {
                let mut buf = Vec::new();
                if f.seek(std::io::SeekFrom::Start(pos)).await.is_ok()
                    && let Ok(bytes_read) = f.read_to_end(&mut buf).await
                {
                    pos = pos.saturating_add(bytes_read as u64);
                    let content = String::from_utf8_lossy(&buf);
                    let all_lines: Vec<&str> = content.lines().collect();
                    let initial_lines = match tail_n {
                        Some(0) => &[][..],
                        Some(n) => &all_lines[all_lines.len().saturating_sub(n)..],
                        None => &all_lines[..],
                    };
                    for line in initial_lines {
                        let chunk = format_log_line(line, show_timestamps, pty);
                        if tx.send(Ok(Frame::data(chunk))).await.is_err() {
                            return;
                        }
                    }
                }
                reader = Some(BufReader::new(f));
            }
            let mut final_flush_done = false;
            loop {
                if tx.is_closed() {
                    break;
                }
                if reader.is_none()
                    && log_path.exists()
                    && let Ok(mut f) = tokio::fs::File::open(&log_path).await
                {
                    let _ = f.seek(std::io::SeekFrom::Start(pos)).await;
                    reader = Some(BufReader::new(f));
                }

                let mut got_line = false;
                if let Some(r) = reader.as_mut() {
                    let mut line = String::new();
                    match r.read_line(&mut line).await {
                        Ok(n) if n > 0 => {
                            pos = pos.saturating_add(n as u64);
                            let trimmed = line.trim_end_matches(&['\r', '\n'][..]);
                            let chunk = format_log_line(trimmed, show_timestamps, pty);
                            if tx.send(Ok(Frame::data(chunk))).await.is_err() {
                                break;
                            }
                            got_line = true;
                        }
                        Ok(_) => {}
                        Err(_) => break,
                    }
                }
                if got_line {
                    continue;
                }

                // Check for log truncation/rotation.
                if let Ok(fmeta) = tokio::fs::metadata(&log_path).await
                    && fmeta.len() < pos
                {
                    pos = 0;
                    reader = None;
                    continue;
                }

                let alive = matches!(state.store.load(&id), Ok(Some(m)) if session_is_alive(&m));
                if !alive {
                    if final_flush_done {
                        break;
                    }
                    final_flush_done = true;
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        });
    }

    let content_type = if pty {
        "application/vnd.docker.raw-stream"
    } else {
        "application/vnd.docker.multiplexed-stream"
    };
    let body = StreamBody::new(ReceiverStream::new(stream_rx)).boxed();
    let resp = Response::builder()
        .status(StatusCode::OK)
        .header("Content-Type", content_type)
        .body(body)
        .expect("build streaming logs response");
    with_docker_headers(resp)
}

async fn handle_container_wait(state: &ApiState, id: &str) -> Response<Full<Bytes>> {
    loop {
        match state.store.load(id) {
            Ok(Some(m)) if !session_is_alive(&m) => {
                let mut exit_code = m.exit_code;
                if exit_code.is_none() && m.command_pid != 0 {
                    // Brief reload in case the supervisor persisted exit_code just after PID exit.
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    if let Ok(Some(reloaded)) = state.store.load(id) {
                        exit_code = reloaded.exit_code;
                    }
                }
                return json_response(
                    StatusCode::OK,
                    &serde_json::json!({
                        "StatusCode": exit_code.unwrap_or(0),
                        "Error": serde_json::Value::Null,
                    }),
                );
            }
            Ok(None) => {
                return json_error(StatusCode::NOT_FOUND, &format!("No such container: {id}"));
            }
            Ok(Some(_)) => {}
            Err(e) => {
                return json_error(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e}"));
            }
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

async fn handle_image_pull(state: &ApiState, raw_query: Option<&str>) -> Response<Full<Bytes>> {
    let query = parse_query(raw_query);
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
    if state.rootfs_dir.join(&full).is_dir() {
        state.record_event("image", "pull", &full);
        let line = serde_json::json!({ "status": "Image is up to date", "id": full });
        let resp = Response::builder()
            .status(StatusCode::OK)
            .header("Content-Type", "application/json")
            .body(Full::new(Bytes::from(format!("{line}\n"))))
            .expect("build image create response");
        return with_docker_headers(resp);
    }

    let puller = match image_puller::ImagePuller::with_config(image_puller::PullConfig {
        verify: false,
    }) {
        Ok(p) => p,
        Err(e) => {
            return json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("failed to create ImagePuller: {e}"),
            );
        }
    };
    match puller.pull(&full).await {
        Ok(_) => {
            state.record_event("image", "pull", &full);
            let mut out = String::new();
            out.push_str(&format!(
                "{}\n",
                serde_json::json!({ "status": format!("Pulling from {full}"), "id": full })
            ));
            out.push_str(&format!(
                "{}\n",
                serde_json::json!({ "status": "Pull complete", "id": full })
            ));
            let resp = Response::builder()
                .status(StatusCode::OK)
                .header("Content-Type", "application/json")
                .body(Full::new(Bytes::from(out)))
                .expect("build image pull response");
            with_docker_headers(resp)
        }
        Err(e) => json_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("failed to pull image '{full}': {e}"),
        ),
    }
}

/// Encode a payload chunk with Docker's 8-byte multiplexed stream header.
/// `stream_type`: `1` = stdout, `2` = stderr.
pub(crate) fn encode_docker_frame(stream_type: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + payload.len());
    out.push(stream_type);
    out.extend_from_slice(&[0u8; 3]);
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    out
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

fn with_docker_headers<B>(mut resp: Response<B>) -> Response<B> {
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
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        if ft.is_file() {
            if let Ok(meta) = entry.metadata() {
                total = total.saturating_add(meta.len());
            }
        } else if ft.is_dir() {
            total = total.saturating_add(dir_size_bytes(&entry.path()));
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
    let binds: Vec<String> = meta.volumes.iter().map(format_volume_spec).collect();
    let mut port_bindings: HashMap<String, Vec<serde_json::Value>> = HashMap::new();
    for port in &meta.ports {
        let key = format!("{}/{}", port.guest_port, port.protocol);
        port_bindings.entry(key).or_default().push(serde_json::json!({
            "HostIp": port.host_ip.to_string(),
            "HostPort": port.host_port.to_string(),
        }));
    }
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
        "HostConfig": {
            "Binds": binds,
            "PortBindings": port_bindings,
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
    #[serde(default)]
    host_config: Option<CreateHostConfig>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct CreateHostConfig {
    #[serde(default)]
    binds: Option<Vec<String>>,
    #[serde(default)]
    port_bindings: Option<HashMap<String, Option<Vec<DockerPortBinding>>>>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct DockerPortBinding {
    #[serde(default)]
    host_ip: Option<String>,
    #[serde(default)]
    host_port: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct CreateExecRequest {
    #[serde(default)]
    cmd: Vec<String>,
    #[serde(default)]
    env: Option<Vec<String>>,
    #[serde(default)]
    working_dir: Option<String>,
    #[serde(default)]
    user: Option<String>,
    #[serde(default)]
    tty: bool,
    #[serde(default)]
    attach_stdout: bool,
    #[serde(default)]
    attach_stderr: bool,
}

fn format_volume_spec(v: &crate::volume_spec::VolumeMount) -> String {
    let src = v
        .volume_name
        .as_deref()
        .map(str::to_string)
        .unwrap_or_else(|| v.source.display().to_string());
    let mode = if v.read_only { ":ro" } else { "" };
    format!("{src}:{}{mode}", v.target.display())
}

fn format_port_spec(p: &network_rs::PortForwardSpec) -> String {
    format!("{}:{}:{}/{}", p.host_ip, p.host_port, p.guest_port, p.protocol)
}

fn parse_host_config(
    hc: Option<CreateHostConfig>,
    volumes_dir: &Path,
) -> std::result::Result<(Vec<crate::volume_spec::VolumeMount>, Vec<network_rs::PortForwardSpec>), String> {
    let Some(hc) = hc else {
        return Ok((Vec::new(), Vec::new()));
    };
    let mut volumes = Vec::new();
    for bind in hc.binds.unwrap_or_default() {
        let mount = crate::volume_spec::parse_volume_spec(&bind, volumes_dir)
            .map_err(|e| format!("invalid bind mount '{bind}': {e}"))?;
        volumes.push(mount);
    }

    let mut raw_ports = Vec::new();
    if let Some(bindings) = hc.port_bindings {
        let mut keys: Vec<_> = bindings.keys().cloned().collect();
        keys.sort();
        for key in keys {
            let Some(entries) = bindings.get(&key).and_then(|v| v.as_ref()) else {
                continue;
            };
            let (guest_port, proto) = match key.split_once('/') {
                Some((p, pr)) => (p.trim(), pr.trim()),
                None => (key.trim(), "tcp"),
            };
            if guest_port.is_empty() {
                return Err(format!("invalid port binding key '{key}'"));
            }
            for entry in entries {
                let host_port = entry.host_port.as_deref().unwrap_or("").trim();
                if host_port.is_empty() {
                    return Err(format!("missing HostPort for port binding '{key}'"));
                }
                let host_ip = entry.host_ip.as_deref().unwrap_or("").trim();
                let spec = if host_ip.is_empty() {
                    format!("{host_port}:{guest_port}/{proto}")
                } else {
                    format!("{host_ip}:{host_port}:{guest_port}/{proto}")
                };
                raw_ports.push(spec);
            }
        }
    }
    let ports = network_rs::parse_port_specs(&raw_ports)
        .map_err(|e| format!("invalid port bindings: {e}"))?;

    Ok((volumes, ports))
}

fn generate_container_name() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("pf-{:x}", nanos & 0xffff_ffff_ffff)
}

fn generate_exec_id(seq: u64) -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("exec-{:x}-{seq}", nanos & 0xffff_ffff)
}

fn evict_exec_records(map: &mut HashMap<String, ExecRecord>) {
    while map.len() >= MAX_EXEC_RECORDS {
        // Prefer evicting the oldest completed record, then oldest non-running
        // record, and only fall back to oldest overall if all are active.
        let victim = map
            .iter()
            .filter(|(_, rec)| !rec.running && rec.exit_code.is_some())
            .min_by_key(|(_, rec)| rec.created_seq)
            .or_else(|| {
                map.iter()
                    .filter(|(_, rec)| !rec.running)
                    .min_by_key(|(_, rec)| rec.created_seq)
            })
            .or_else(|| map.iter().min_by_key(|(_, rec)| rec.created_seq))
            .map(|(k, _)| k.clone());
        match victim {
            Some(key) => {
                map.remove(&key);
            }
            None => break,
        }
    }
}

fn volume_record_json(v: &crate::commands::volume::VolumeRecord) -> serde_json::Value {
    serde_json::json!({
        "Name": v.name,
        "Driver": v.driver,
        "Mountpoint": v.mountpoint.display().to_string(),
        "CreatedAt": v.created_at,
        "Labels": {},
        "Scope": "local",
        "Options": serde_json::Value::Null,
    })
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct CreateVolumeRequest {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    driver: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct NetworkRecord {
    id: String,
    name: String,
    driver: String,
    created: String,
    labels: HashMap<String, String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct CreateNetworkRequest {
    name: String,
    #[serde(default)]
    driver: Option<String>,
    #[serde(default)]
    labels: Option<HashMap<String, String>>,
}

fn network_record_json(n: &NetworkRecord) -> serde_json::Value {
    serde_json::json!({
        "Name": n.name,
        "Id": n.id,
        "Created": n.created,
        "Scope": "local",
        "Driver": n.driver,
        "EnableIPv6": false,
        "Internal": false,
        "Attachable": false,
        "Ingress": false,
        "Labels": n.labels,
        "Containers": {},
    })
}

fn list_networks(dir: &Path) -> Result<Vec<NetworkRecord>> {
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let p = entry.path();
        if p.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        if let Ok(raw) = std::fs::read_to_string(&p)
            && let Ok(rec) = serde_json::from_str::<NetworkRecord>(&raw)
        {
            out.push(rec);
        }
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(out)
}

fn find_network(dir: &Path, id_or_name: &str) -> Result<Option<NetworkRecord>> {
    Ok(list_networks(dir)?
        .into_iter()
        .find(|n| n.id == id_or_name || n.name == id_or_name))
}

fn create_network(
    dir: &Path,
    name: &str,
    driver: &str,
    labels: HashMap<String, String>,
) -> Result<NetworkRecord> {
    if name.is_empty() || name.contains('/') || name.contains('\\') || name.contains("..") {
        anyhow::bail!("invalid network name '{name}'");
    }
    std::fs::create_dir_all(dir)?;
    if find_network(dir, name)?.is_some() {
        anyhow::bail!("network with name '{name}' already exists");
    }
    let id = generate_container_name().replace("pf-", "net-");
    let rec = NetworkRecord {
        id: id.clone(),
        name: name.to_string(),
        driver: driver.to_string(),
        created: crate::commands::volume::format_utc_iso8601(now_unix()),
        labels,
    };
    let path = dir.join(format!("{id}.json"));
    std::fs::write(path, serde_json::to_string_pretty(&rec)?)?;
    Ok(rec)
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

    if method == Method::GET && path == "/events" {
        let since = query.get("since").and_then(|v| v.parse::<u64>().ok());
        let until = query.get("until").and_then(|v| v.parse::<u64>().ok());
        let mut out = String::new();
        if let Ok(buf) = state.events.lock() {
            for ev in buf.iter() {
                if let Some(s) = since
                    && ev.time < s
                {
                    continue;
                }
                if let Some(u) = until
                    && ev.time > u
                {
                    continue;
                }
                if let Ok(line) = serde_json::to_string(ev) {
                    out.push_str(&line);
                    out.push('\n');
                }
            }
        }
        let resp = Response::builder()
            .status(StatusCode::OK)
            .header("Content-Type", "application/json")
            .body(Full::new(Bytes::from(out)))
            .expect("build events response");
        return with_docker_headers(resp);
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
            state.record_event("image", "pull", &full);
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
                Ok(_) => {
                    state.record_event("image", "delete", &decoded);
                    json_response(
                        StatusCode::OK,
                        &serde_json::json!([{ "Deleted": decoded }]),
                    )
                }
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

        let (volumes, ports) = match parse_host_config(req.host_config, &state.volumes_dir) {
            Ok(parsed) => parsed,
            Err(msg) => return json_error(StatusCode::BAD_REQUEST, &msg),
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
            volumes,
            ports,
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
        let _ = std::fs::remove_file(state.log_path_for(&name));

        state.record_event("container", "create", &name);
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
            if SessionStore::validate_name(&id).is_err() {
                return json_error(StatusCode::BAD_REQUEST, &format!("invalid container id: {id}"));
            }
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
            if SessionStore::validate_name(&id).is_err() {
                return json_error(StatusCode::BAD_REQUEST, &format!("invalid container id: {id}"));
            }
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
            let volume_specs: Vec<String> = meta.volumes.iter().map(format_volume_spec).collect();
            let port_specs: Vec<String> = meta.ports.iter().map(format_port_spec).collect();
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
                volumes: &volume_specs,
                cap_add: &meta.cap_add,
                ports: &port_specs,
                tty: meta.pty,
            };
            return match session::create_with_options_and_cwd(&opts, spec.cwd.as_deref()) {
                Ok(()) => {
                    state.record_event("container", "start", &id);
                    empty_response(StatusCode::NO_CONTENT)
                }
                Err(e) => json_error(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e}")),
            };
        }
        if method == Method::POST
            && let Some(id) = rest.strip_suffix("/restart")
        {
            let id = percent_decode(id);
            if SessionStore::validate_name(&id).is_err() {
                return json_error(StatusCode::BAD_REQUEST, &format!("invalid container id: {id}"));
            }
            let meta = match state.store.load(&id) {
                Ok(Some(m)) => m,
                Ok(None) => {
                    return json_error(StatusCode::NOT_FOUND, &format!("No such container: {id}"));
                }
                Err(e) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e}")),
            };
            let Some(spec) = meta.launch_spec.as_ref() else {
                return json_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "container is missing launch specification",
                );
            };
            if session_is_alive(&meta) {
                let _ = SessionStore::mark_stop_requested(&id);
                if let Err(e) = session::stop_keep_metadata(&id) {
                    return json_error(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e}"));
                }
            }
            let cmd_args: Vec<String> = std::iter::once(spec.command.clone())
                .chain(spec.args.clone())
                .collect();
            let volume_specs: Vec<String> = meta.volumes.iter().map(format_volume_spec).collect();
            let port_specs: Vec<String> = meta.ports.iter().map(format_port_spec).collect();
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
                volumes: &volume_specs,
                cap_add: &meta.cap_add,
                ports: &port_specs,
                tty: meta.pty,
            };
            return match session::create_with_options_and_cwd(&opts, spec.cwd.as_deref()) {
                Ok(()) => {
                    state.record_event("container", "restart", &id);
                    empty_response(StatusCode::NO_CONTENT)
                }
                Err(e) => json_error(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e}")),
            };
        }
        if method == Method::POST
            && let Some(id) = rest.strip_suffix("/pause")
        {
            let id = percent_decode(id);
            if SessionStore::validate_name(&id).is_err() {
                return json_error(StatusCode::BAD_REQUEST, &format!("invalid container id: {id}"));
            }
            let meta = match state.store.load(&id) {
                Ok(Some(m)) => m,
                Ok(None) => {
                    return json_error(StatusCode::NOT_FOUND, &format!("No such container: {id}"));
                }
                Err(e) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e}")),
            };
            if !session_is_alive(&meta) {
                return json_error(StatusCode::CONFLICT, &format!("Container {id} is not running"));
            }
            if meta.state == SessionState::Frozen {
                return json_error(StatusCode::CONFLICT, &format!("Container {id} is already paused"));
            }
            return match crate::daemon::freeze_session(&meta.socket, &id) {
                Ok(()) => {
                    state.record_event("container", "pause", &id);
                    empty_response(StatusCode::NO_CONTENT)
                }
                Err(e) => json_error(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e}")),
            };
        }
        if method == Method::POST
            && let Some(id) = rest.strip_suffix("/unpause")
        {
            let id = percent_decode(id);
            if SessionStore::validate_name(&id).is_err() {
                return json_error(StatusCode::BAD_REQUEST, &format!("invalid container id: {id}"));
            }
            let meta = match state.store.load(&id) {
                Ok(Some(m)) => m,
                Ok(None) => {
                    return json_error(StatusCode::NOT_FOUND, &format!("No such container: {id}"));
                }
                Err(e) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e}")),
            };
            if !session_is_alive(&meta) || meta.state != SessionState::Frozen {
                return json_error(StatusCode::CONFLICT, &format!("Container {id} is not paused"));
            }
            return match crate::daemon::unfreeze_session(&meta.socket, &id) {
                Ok(()) => {
                    state.record_event("container", "unpause", &id);
                    empty_response(StatusCode::NO_CONTENT)
                }
                Err(e) => json_error(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e}")),
            };
        }
        if method == Method::POST
            && let Some(id) = rest.strip_suffix("/rename")
        {
            let id = percent_decode(id);
            if SessionStore::validate_name(&id).is_err() {
                return json_error(StatusCode::BAD_REQUEST, &format!("invalid container id: {id}"));
            }
            let Some(new_name) = query.get("name").filter(|n| !n.is_empty()) else {
                return json_error(StatusCode::BAD_REQUEST, "missing name query parameter");
            };
            if SessionStore::validate_name(new_name).is_err() {
                return json_error(
                    StatusCode::BAD_REQUEST,
                    &format!("invalid container name: {new_name}"),
                );
            }
            return match state.store.rename(&id, new_name) {
                Ok(_) => {
                    state.record_event("container", "rename", new_name);
                    empty_response(StatusCode::NO_CONTENT)
                }
                Err(e) => {
                    let msg = format!("{e}");
                    let code = if msg.contains("not found") {
                        StatusCode::NOT_FOUND
                    } else if msg.contains("already in use") || msg.contains("running session") {
                        StatusCode::CONFLICT
                    } else {
                        StatusCode::INTERNAL_SERVER_ERROR
                    };
                    json_error(code, &msg)
                }
            };
        }
        if method == Method::POST
            && let Some(id) = rest.strip_suffix("/stop")
        {
            let id = percent_decode(id);
            if SessionStore::validate_name(&id).is_err() {
                return json_error(StatusCode::BAD_REQUEST, &format!("invalid container id: {id}"));
            }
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
            return match session::stop_keep_metadata(&id) {
                Ok(()) => {
                    state.record_event("container", "stop", &id);
                    empty_response(StatusCode::NO_CONTENT)
                }
                Err(e) => json_error(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e}")),
            };
        }
        if method == Method::POST
            && let Some(id) = rest.strip_suffix("/kill")
        {
            let id = percent_decode(id);
            if SessionStore::validate_name(&id).is_err() {
                return json_error(StatusCode::BAD_REQUEST, &format!("invalid container id: {id}"));
            }
            match state.store.load(&id) {
                Ok(Some(_)) => {}
                Ok(None) => {
                    return json_error(StatusCode::NOT_FOUND, &format!("No such container: {id}"));
                }
                Err(e) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e}")),
            };
            let _ = SessionStore::mark_stop_requested(&id);
            return match session::stop_keep_metadata(&id) {
                Ok(()) => {
                    state.record_event("container", "kill", &id);
                    empty_response(StatusCode::NO_CONTENT)
                }
                Err(e) => json_error(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e}")),
            };
        }
        if method == Method::GET
            && let Some(id) = rest.strip_suffix("/logs")
        {
            let id = percent_decode(id);
            if SessionStore::validate_name(&id).is_err() {
                return json_error(StatusCode::BAD_REQUEST, &format!("invalid container id: {id}"));
            }
            let meta = match state.store.load(&id) {
                Ok(Some(m)) => m,
                Ok(None) => {
                    return json_error(StatusCode::NOT_FOUND, &format!("No such container: {id}"));
                }
                Err(e) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e}")),
            };
            let include_stdout = query.get("stdout").is_none_or(|v| is_truthy(Some(v)));
            let include_stderr = query.get("stderr").is_none_or(|v| is_truthy(Some(v)));
            let show_timestamps = is_truthy(query.get("timestamps"));
            let tail_n = query
                .get("tail")
                .filter(|t| t.as_str() != "all")
                .and_then(|t| t.parse::<usize>().ok());

            let mut body_bytes = Vec::new();
            let log_path = state.log_path_for(&id);
            if (include_stdout || include_stderr) && log_path.exists() {
                let raw_lines = match tail_n {
                    Some(n) => tail_file(log_path, n).unwrap_or_default(),
                    None => std::fs::read_to_string(log_path)
                        .map(|s| s.lines().map(String::from).collect())
                        .unwrap_or_default(),
                };
                for line in raw_lines {
                    let formatted = if show_timestamps {
                        format!("{line}\n")
                    } else {
                        format!("{}\n", strip_timestamp(&line))
                    };
                    if meta.pty {
                        body_bytes.extend_from_slice(formatted.as_bytes());
                    } else {
                        body_bytes.extend_from_slice(&encode_docker_frame(1, formatted.as_bytes()));
                    }
                }
            }

            let content_type = if meta.pty {
                "application/vnd.docker.raw-stream"
            } else {
                "application/vnd.docker.multiplexed-stream"
            };
            let resp = Response::builder()
                .status(StatusCode::OK)
                .header("Content-Type", content_type)
                .body(Full::new(Bytes::from(body_bytes)))
                .expect("build logs response");
            return with_docker_headers(resp);
        }
        if method == Method::POST
            && let Some(id) = rest.strip_suffix("/exec")
        {
            let id = percent_decode(id);
            if SessionStore::validate_name(&id).is_err() {
                return json_error(StatusCode::BAD_REQUEST, &format!("invalid container id: {id}"));
            }
            match state.store.load(&id) {
                Ok(Some(_)) => {}
                Ok(None) => {
                    return json_error(StatusCode::NOT_FOUND, &format!("No such container: {id}"));
                }
                Err(e) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e}")),
            };
            let req: CreateExecRequest = match serde_json::from_slice(body) {
                Ok(r) => r,
                Err(e) => {
                    return json_error(StatusCode::BAD_REQUEST, &format!("invalid JSON body: {e}"));
                }
            };
            if req.cmd.is_empty() {
                return json_error(StatusCode::BAD_REQUEST, "exec Cmd must not be empty");
            }
            let exec_id = match state.execs.lock() {
                Ok(mut map) => {
                    evict_exec_records(&mut map);
                    let seq = EXEC_SEQ.fetch_add(1, Ordering::Relaxed);
                    let eid = generate_exec_id(seq);
                    map.insert(
                        eid.clone(),
                        ExecRecord {
                            id: eid.clone(),
                            container_id: id,
                            cmd: req.cmd,
                            env: req.env.unwrap_or_default(),
                            working_dir: req.working_dir.unwrap_or_default(),
                            user: req.user.unwrap_or_default(),
                            tty: req.tty,
                            attach_stdout: req.attach_stdout,
                            attach_stderr: req.attach_stderr,
                            running: false,
                            exit_code: None,
                            created_seq: seq,
                        },
                    );
                    eid
                }
                Err(e) => {
                    return json_error(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        &format!("exec registry error: {e}"),
                    );
                }
            };
            return json_response(StatusCode::CREATED, &serde_json::json!({ "Id": exec_id }));
        }
        if method == Method::POST
            && let Some(id) = rest.strip_suffix("/wait")
        {
            let id = percent_decode(id);
            if SessionStore::validate_name(&id).is_err() {
                return json_error(StatusCode::BAD_REQUEST, &format!("invalid container id: {id}"));
            }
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
            if SessionStore::validate_name(&id).is_err() {
                return json_error(StatusCode::BAD_REQUEST, &format!("invalid container id: {id}"));
            }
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
                Ok(()) => {
                    let _ = std::fs::remove_file(state.log_path_for(&id));
                    state.record_event("container", "destroy", &id);
                    empty_response(StatusCode::NO_CONTENT)
                }
                Err(e) => json_error(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e}")),
            };
        }
    }

    // ── Volumes ──
    if method == Method::GET && path == "/volumes" {
        return match crate::commands::volume::list_volumes(&state.volumes_dir) {
            Ok(vols) => {
                let items: Vec<_> = vols.iter().map(volume_record_json).collect();
                json_response(
                    StatusCode::OK,
                    &serde_json::json!({ "Volumes": items, "Warnings": serde_json::Value::Null }),
                )
            }
            Err(e) => json_error(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e}")),
        };
    }
    if method == Method::POST && path == "/volumes/create" {
        let req: CreateVolumeRequest = match serde_json::from_slice(body) {
            Ok(r) => r,
            Err(e) => {
                return json_error(StatusCode::BAD_REQUEST, &format!("invalid JSON body: {e}"));
            }
        };
        let name = req
            .name
            .filter(|n| !n.is_empty())
            .unwrap_or_else(generate_container_name);
        let driver = req.driver.filter(|d| !d.is_empty()).unwrap_or_else(|| "local".to_string());
        if let Err(e) = crate::commands::volume::validate_volume_name(&name) {
            return json_error(StatusCode::BAD_REQUEST, &format!("{e}"));
        }
        return match crate::commands::volume::create_volume(&state.volumes_dir, &name, &driver) {
            Ok(rec) => {
                state.record_event("volume", "create", &name);
                json_response(StatusCode::CREATED, &volume_record_json(&rec))
            }
            Err(e) => {
                let msg = format!("{e}");
                let code = if msg.contains("already exists") {
                    StatusCode::CONFLICT
                } else {
                    StatusCode::INTERNAL_SERVER_ERROR
                };
                json_error(code, &msg)
            }
        };
    }
    if let Some(rest) = path.strip_prefix("/volumes/")
        && !rest.contains('/')
    {
        let name = percent_decode(rest);
        if crate::commands::volume::validate_volume_name(&name).is_err() {
            return json_error(StatusCode::BAD_REQUEST, &format!("invalid volume name: {name}"));
        }
        if method == Method::GET {
            return match crate::commands::volume::inspect_volume(&state.volumes_dir, &name) {
                Ok(Some(rec)) => json_response(StatusCode::OK, &volume_record_json(&rec)),
                Ok(None) => json_error(StatusCode::NOT_FOUND, &format!("No such volume: {name}")),
                Err(e) => json_error(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e}")),
            };
        }
        if method == Method::DELETE {
            let force = is_truthy(query.get("force"));
            if !force {
                let in_use = list_sessions_raw(&state.store).into_iter().any(|m| {
                    session_is_alive(&m)
                        && m.volumes
                            .iter()
                            .any(|v| v.volume_name.as_deref() == Some(name.as_str()))
                });
                if in_use {
                    return json_error(
                        StatusCode::CONFLICT,
                        &format!("volume '{name}' is in use by a running container"),
                    );
                }
            }
            return match crate::commands::volume::remove_volume(&state.volumes_dir, &name) {
                Ok(true) => {
                    state.record_event("volume", "destroy", &name);
                    empty_response(StatusCode::NO_CONTENT)
                }
                Ok(false) => json_error(StatusCode::NOT_FOUND, &format!("No such volume: {name}")),
                Err(e) => json_error(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e}")),
            };
        }
    }

    // ── Networks ──
    if method == Method::GET && path == "/networks" {
        return match list_networks(&state.networks_dir) {
            Ok(nets) => {
                let items: Vec<_> = nets.iter().map(network_record_json).collect();
                json_response(StatusCode::OK, &items)
            }
            Err(e) => json_error(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e}")),
        };
    }
    if method == Method::POST && path == "/networks/create" {
        let req: CreateNetworkRequest = match serde_json::from_slice(body) {
            Ok(r) => r,
            Err(e) => {
                return json_error(StatusCode::BAD_REQUEST, &format!("invalid JSON body: {e}"));
            }
        };
        let driver = req
            .driver
            .filter(|d| !d.is_empty())
            .unwrap_or_else(|| "bridge".to_string());
        return match create_network(
            &state.networks_dir,
            &req.name,
            &driver,
            req.labels.unwrap_or_default(),
        ) {
            Ok(rec) => {
                state.record_event("network", "create", &rec.id);
                json_response(
                    StatusCode::CREATED,
                    &serde_json::json!({ "Id": rec.id, "Warning": "" }),
                )
            }
            Err(e) => {
                let msg = format!("{e}");
                let code = if msg.contains("already exists") {
                    StatusCode::CONFLICT
                } else {
                    StatusCode::BAD_REQUEST
                };
                json_error(code, &msg)
            }
        };
    }
    if let Some(rest) = path.strip_prefix("/networks/")
        && !rest.contains('/')
    {
        let id_or_name = percent_decode(rest);
        if method == Method::GET {
            return match find_network(&state.networks_dir, &id_or_name) {
                Ok(Some(rec)) => json_response(StatusCode::OK, &network_record_json(&rec)),
                Ok(None) => json_error(
                    StatusCode::NOT_FOUND,
                    &format!("network {id_or_name} not found"),
                ),
                Err(e) => json_error(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e}")),
            };
        }
        if method == Method::DELETE {
            let rec = match find_network(&state.networks_dir, &id_or_name) {
                Ok(Some(r)) => r,
                Ok(None) => {
                    return json_error(
                        StatusCode::NOT_FOUND,
                        &format!("network {id_or_name} not found"),
                    );
                }
                Err(e) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e}")),
            };
            let in_use = list_sessions_raw(&state.store).into_iter().any(|m| {
                session_is_alive(&m)
                    && m.launch_spec.as_ref().and_then(|s| s.network.as_deref()).is_some_and(|n| {
                        n == rec.name || n == rec.id
                    })
            });
            if in_use {
                return json_error(
                    StatusCode::CONFLICT,
                    &format!("network '{}' has active endpoints", rec.name),
                );
            }
            let p = state.networks_dir.join(format!("{}.json", rec.id));
            if let Err(e) = std::fs::remove_file(&p) {
                return json_error(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e}"));
            }
            state.record_event("network", "destroy", &rec.id);
            return empty_response(StatusCode::NO_CONTENT);
        }
    }

    // ── Exec ──
    if let Some(rest) = path.strip_prefix("/exec/") {
        if method == Method::GET
            && let Some(id) = rest.strip_suffix("/json")
        {
            let id = percent_decode(id);
            let record = match state.execs.lock() {
                Ok(map) => map.get(&id).cloned(),
                Err(e) => {
                    return json_error(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        &format!("exec registry error: {e}"),
                    );
                }
            };
            let Some(rec) = record else {
                return json_error(StatusCode::NOT_FOUND, &format!("No such exec instance: {id}"));
            };
            let (entrypoint, arguments) = match rec.cmd.split_first() {
                Some((c, rest)) => (c.as_str(), rest),
                None => ("", &[][..]),
            };
            return json_response(
                StatusCode::OK,
                &serde_json::json!({
                    "ID": rec.id,
                    "Running": rec.running,
                    "ExitCode": rec.exit_code,
                    "ContainerID": rec.container_id,
                    "ProcessConfig": {
                        "tty": rec.tty,
                        "entrypoint": entrypoint,
                        "arguments": arguments,
                    },
                }),
            );
        }
        if method == Method::POST
            && let Some(id) = rest.strip_suffix("/start")
        {
            let id = percent_decode(id);
            let exists = match state.execs.lock() {
                Ok(map) => map.contains_key(&id),
                Err(e) => {
                    return json_error(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        &format!("exec registry error: {e}"),
                    );
                }
            };
            if !exists {
                return json_error(StatusCode::NOT_FOUND, &format!("No such exec instance: {id}"));
            }
            return json_error(
                StatusCode::CONFLICT,
                "exec start requires a running container over the HTTP server transport",
            );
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
        let volumes = dir.path().join("volumes");
        std::fs::create_dir_all(&volumes).unwrap();
        let networks = dir.path().join("networks");
        std::fs::create_dir_all(&networks).unwrap();
        let logs = dir.path().join("logs");
        std::fs::create_dir_all(&logs).unwrap();
        let (events_tx, _) = broadcast::channel(MAX_BUFFERED_EVENTS);
        let state = ApiState {
            store: SessionStore::with_dir(sessions),
            rootfs_dir: rootfs,
            volumes_dir: volumes,
            networks_dir: networks,
            logs_dir: Some(logs),
            events: Arc::new(Mutex::new(VecDeque::with_capacity(MAX_BUFFERED_EVENTS))),
            events_tx,
            execs: Arc::new(Mutex::new(HashMap::new())),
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

    #[test]
    fn docker_multiplex_frame_encoding() {
        let frame = encode_docker_frame(1, b"hello\n");
        assert_eq!(frame.len(), 8 + 6);
        assert_eq!(&frame[0..4], &[1, 0, 0, 0]);
        assert_eq!(&frame[4..8], &6u32.to_be_bytes());
        assert_eq!(&frame[8..], b"hello\n");
    }

    #[tokio::test]
    async fn container_logs_tail_timestamps_and_tty_framing() {
        let (_tmp, state) = test_state();
        let logs_dir = state.logs_dir.clone().unwrap();

        for (name, tty) in [("mux", false), ("raw", true)] {
            let payload = serde_json::json!({
                "Image": "alpine",
                "Cmd": ["sh"],
                "Tty": tty,
            });
            let c = route_request(
                &state,
                &Method::POST,
                "/containers/create",
                Some(&format!("name={name}")),
                &serde_json::to_vec(&payload).unwrap(),
            );
            assert_eq!(c.status(), StatusCode::CREATED);
            std::fs::write(
                logs_dir.join(format!("{name}.log")),
                "2026-12-29 10:00:00 │ first\n2026-12-29 10:00:01 │ second\n2026-12-29 10:00:02 │ third\n",
            )
            .unwrap();
        }

        // Non-TTY multiplexed stream with tail=2 and timestamps=0
        let mux_resp = route_request(
            &state,
            &Method::GET,
            "/containers/mux/logs",
            Some("stdout=1&tail=2&timestamps=0"),
            &[],
        );
        assert_eq!(mux_resp.status(), StatusCode::OK);
        assert_eq!(
            mux_resp.headers().get("Content-Type").unwrap(),
            "application/vnd.docker.multiplexed-stream"
        );
        let bytes = body_bytes(mux_resp).await;
        let expected_line1 = encode_docker_frame(1, b"second\n");
        let expected_line2 = encode_docker_frame(1, b"third\n");
        let mut expected = Vec::new();
        expected.extend_from_slice(&expected_line1);
        expected.extend_from_slice(&expected_line2);
        assert_eq!(&bytes[..], &expected[..]);

        // TTY raw stream with timestamps=1
        let raw_resp = route_request(
            &state,
            &Method::GET,
            "/containers/raw/logs",
            Some("stdout=1&tail=1&timestamps=1"),
            &[],
        );
        assert_eq!(raw_resp.status(), StatusCode::OK);
        assert_eq!(
            raw_resp.headers().get("Content-Type").unwrap(),
            "application/vnd.docker.raw-stream"
        );
        assert_eq!(
            &body_bytes(raw_resp).await[..],
            "2026-12-29 10:00:02 │ third\n".as_bytes()
        );

        let missing = route_request(&state, &Method::GET, "/containers/nope/logs", None, &[]);
        assert_eq!(missing.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn events_and_cached_image_pull_record_lifecycle() {
        let (_tmp, state) = test_state();
        std::fs::create_dir_all(state.rootfs_dir.join("alpine")).unwrap();

        let pull_resp = handle_image_pull(&state, Some("fromImage=alpine")).await;
        assert_eq!(pull_resp.status(), StatusCode::OK);
        let pull_text = String::from_utf8(body_bytes(pull_resp).await.to_vec()).unwrap();
        assert!(pull_text.contains("Image is up to date"));

        let payload = serde_json::json!({ "Image": "alpine", "Cmd": ["true"] });
        let create = route_request(
            &state,
            &Method::POST,
            "/containers/create",
            Some("name=ev-demo"),
            &serde_json::to_vec(&payload).unwrap(),
        );
        assert_eq!(create.status(), StatusCode::CREATED);
        let del = route_request(&state, &Method::DELETE, "/containers/ev-demo", None, &[]);
        assert_eq!(del.status(), StatusCode::NO_CONTENT);

        let ev_resp = route_request(&state, &Method::GET, "/events", None, &[]);
        assert_eq!(ev_resp.status(), StatusCode::OK);
        let ev_text = String::from_utf8(body_bytes(ev_resp).await.to_vec()).unwrap();
        let events: Vec<serde_json::Value> = ev_text
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(events.len(), 3);
        assert_eq!(events[0]["Type"], "image");
        assert_eq!(events[0]["Action"], "pull");
        assert_eq!(events[0]["Actor"]["ID"], "alpine");
        assert_eq!(events[1]["Type"], "container");
        assert_eq!(events[1]["Action"], "create");
        assert_eq!(events[1]["Actor"]["ID"], "ev-demo");
        assert_eq!(events[2]["Type"], "container");
        assert_eq!(events[2]["Action"], "destroy");
        assert_eq!(events[2]["Actor"]["ID"], "ev-demo");
    }

    #[tokio::test]
    async fn container_create_parses_host_config_binds_and_port_bindings() {
        let (tmp, state) = test_state();
        let host_data = tmp.path().join("host-data");
        std::fs::create_dir_all(&host_data).unwrap();
        std::fs::create_dir_all(state.volumes_dir.join("cachevol")).unwrap();

        let payload = serde_json::json!({
            "Image": "alpine",
            "Cmd": ["sh"],
            "HostConfig": {
                "Binds": [
                    format!("{}:/data:ro", host_data.display()),
                    "cachevol:/cache"
                ],
                "PortBindings": {
                    "80/tcp": [{ "HostIp": "127.0.0.1", "HostPort": "8080" }],
                    "53/udp": [{ "HostPort": "1053" }]
                }
            }
        });
        let create = route_request(
            &state,
            &Method::POST,
            "/containers/create",
            Some("name=hc-demo"),
            &serde_json::to_vec(&payload).unwrap(),
        );
        assert_eq!(create.status(), StatusCode::CREATED);

        let insp = route_request(&state, &Method::GET, "/containers/hc-demo/json", None, &[]);
        assert_eq!(insp.status(), StatusCode::OK);
        let ij: serde_json::Value = serde_json::from_slice(&body_bytes(insp).await).unwrap();
        let binds = ij["HostConfig"]["Binds"].as_array().unwrap();
        assert_eq!(binds.len(), 2);
        assert_eq!(
            binds[0].as_str().unwrap(),
            format!("{}:/data:ro", host_data.display())
        );
        assert_eq!(binds[1].as_str().unwrap(), "cachevol:/cache");

        assert_eq!(
            ij["HostConfig"]["PortBindings"]["80/tcp"][0]["HostIp"],
            "127.0.0.1"
        );
        assert_eq!(
            ij["HostConfig"]["PortBindings"]["80/tcp"][0]["HostPort"],
            "8080"
        );
        assert_eq!(
            ij["HostConfig"]["PortBindings"]["53/udp"][0]["HostPort"],
            "1053"
        );

        let meta = state.store.load("hc-demo").unwrap().unwrap();
        assert_eq!(meta.volumes.len(), 2);
        assert_eq!(meta.ports.len(), 2);
        assert_eq!(
            format_port_spec(&meta.ports[0]),
            "127.0.0.1:1053:53/udp"
        );
        assert_eq!(
            format_port_spec(&meta.ports[1]),
            "127.0.0.1:8080:80/tcp"
        );

        // Invalid bind mount returns 400.
        let bad_bind = serde_json::json!({
            "Image": "alpine",
            "HostConfig": { "Binds": ["not-a-valid-bind"] }
        });
        let r_bad_bind = route_request(
            &state,
            &Method::POST,
            "/containers/create",
            Some("name=bad-bind"),
            &serde_json::to_vec(&bad_bind).unwrap(),
        );
        assert_eq!(r_bad_bind.status(), StatusCode::BAD_REQUEST);

        // Invalid port binding returns 400.
        let bad_port = serde_json::json!({
            "Image": "alpine",
            "HostConfig": {
                "PortBindings": {
                    "80/tcp": [{ "HostPort": "notaport" }]
                }
            }
        });
        let r_bad_port = route_request(
            &state,
            &Method::POST,
            "/containers/create",
            Some("name=bad-port"),
            &serde_json::to_vec(&bad_port).unwrap(),
        );
        assert_eq!(r_bad_port.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn exec_create_inspect_and_start_lifecycle() {
        let (_tmp, state) = test_state();
        let missing_c = route_request(
            &state,
            &Method::POST,
            "/containers/nope/exec",
            None,
            br#"{"Cmd":["ls"]}"#,
        );
        assert_eq!(missing_c.status(), StatusCode::NOT_FOUND);

        let create_c = route_request(
            &state,
            &Method::POST,
            "/containers/create",
            Some("name=exec-demo"),
            br#"{"Image":"alpine","Cmd":["sh"]}"#,
        );
        assert_eq!(create_c.status(), StatusCode::CREATED);

        let empty_cmd = route_request(
            &state,
            &Method::POST,
            "/containers/exec-demo/exec",
            None,
            br#"{"Cmd":[]}"#,
        );
        assert_eq!(empty_cmd.status(), StatusCode::BAD_REQUEST);

        let create_exec = route_request(
            &state,
            &Method::POST,
            "/v1.45/containers/exec-demo/exec",
            None,
            br#"{"Cmd":["ls","-la"],"Tty":true,"AttachStdout":true}"#,
        );
        assert_eq!(create_exec.status(), StatusCode::CREATED);
        let ej: serde_json::Value = serde_json::from_slice(&body_bytes(create_exec).await).unwrap();
        let exec_id = ej["Id"].as_str().unwrap();

        let insp = route_request(
            &state,
            &Method::GET,
            &format!("/exec/{exec_id}/json"),
            None,
            &[],
        );
        assert_eq!(insp.status(), StatusCode::OK);
        let ij: serde_json::Value = serde_json::from_slice(&body_bytes(insp).await).unwrap();
        assert_eq!(ij["ContainerID"], "exec-demo");
        assert_eq!(ij["Running"], false);
        assert_eq!(ij["ProcessConfig"]["entrypoint"], "ls");
        assert_eq!(ij["ProcessConfig"]["arguments"][0], "-la");

        let start = route_request(
            &state,
            &Method::POST,
            &format!("/exec/{exec_id}/start"),
            None,
            br#"{"Detach":false}"#,
        );
        assert_eq!(start.status(), StatusCode::CONFLICT);
        let async_start = handle_exec_start(Arc::new(state.clone()), exec_id.to_string(), br#"{"Detach":false}"#).await;
        assert_eq!(async_start.status(), StatusCode::CONFLICT);
        let async_missing = handle_exec_start(Arc::new(state.clone()), "missing".to_string(), &[]).await;
        assert_eq!(async_missing.status(), StatusCode::NOT_FOUND);

        let missing_exec = route_request(&state, &Method::POST, "/exec/missing/start", None, &[]);
        assert_eq!(missing_exec.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn events_stream_replays_and_delivers_live_events() {
        let (_tmp, state) = test_state();
        let state = Arc::new(state);
        state.record_event("container", "create", "ev1");

        let future_until = now_unix() + 2;
        let query = format!("until={future_until}");
        let resp = handle_events_stream(Arc::clone(&state), Some(&query)).await;
        assert_eq!(resp.status(), StatusCode::OK);

        // Emit a live event after opening the stream.
        let emitter = Arc::clone(&state);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            emitter.record_event("container", "start", "ev1");
        });

        let collected = tokio::time::timeout(
            Duration::from_secs(5),
            resp.into_body().collect(),
        )
        .await
        .expect("events stream timed out")
        .unwrap()
        .to_bytes();
        let text = String::from_utf8(collected.to_vec()).unwrap();
        let events: Vec<serde_json::Value> = text
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(events.len(), 2);
        assert_eq!(events[0]["Action"], "create");
        assert_eq!(events[1]["Action"], "start");
    }

    #[tokio::test]
    async fn events_bounded_past_until_returns_immediately() {
        let (_tmp, state) = test_state();
        let state = Arc::new(state);
        state.record_event("container", "create", "old-ev");
        let past_until = now_unix().saturating_sub(10);
        let query = format!("until={past_until}");
        let resp = handle_events_stream(state, Some(&query)).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let collected = resp.into_body().collect().await.unwrap().to_bytes();
        assert!(collected.is_empty());
    }

    #[tokio::test]
    async fn logs_follow_streams_backlog_and_closes_on_stopped_container() {
        let (_tmp, state) = test_state();
        let logs_dir = state.logs_dir.clone().unwrap();
        let c = route_request(
            &state,
            &Method::POST,
            "/containers/create",
            Some("name=follow-demo"),
            br#"{"Image":"alpine","Cmd":["sh"],"Tty":false}"#,
        );
        assert_eq!(c.status(), StatusCode::CREATED);
        std::fs::write(
            logs_dir.join("follow-demo.log"),
            "2026-12-29 10:00:00 │ line-one\n2026-12-29 10:00:01 │ line-two\n",
        )
        .unwrap();

        let resp = handle_logs_follow(
            Arc::new(state),
            "follow-demo".to_string(),
            parse_query(Some("stdout=1&tail=1&follow=1")),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get("Content-Type").unwrap(),
            "application/vnd.docker.multiplexed-stream"
        );
        let bytes = tokio::time::timeout(
            Duration::from_secs(2),
            resp.into_body().collect(),
        )
        .await
        .expect("logs follow did not close for stopped container")
        .unwrap()
        .to_bytes();
        assert_eq!(&bytes[..], &encode_docker_frame(1, b"line-two\n")[..]);
    }

    #[tokio::test]
    async fn container_wait_handles_missing_and_stopped() {
        let (_tmp, state) = test_state();
        let missing = handle_container_wait(&state, "nope").await;
        assert_eq!(missing.status(), StatusCode::NOT_FOUND);

        let c = route_request(
            &state,
            &Method::POST,
            "/containers/create",
            Some("name=wait-demo"),
            br#"{"Image":"alpine","Cmd":["true"]}"#,
        );
        assert_eq!(c.status(), StatusCode::CREATED);
        let w = handle_container_wait(&state, "wait-demo").await;
        assert_eq!(w.status(), StatusCode::OK);
        let wj: serde_json::Value = serde_json::from_slice(&body_bytes(w).await).unwrap();
        assert_eq!(wj["StatusCode"], 0);
        assert!(wj["Error"].is_null());
    }

    #[tokio::test]
    async fn container_rename_and_pause_unpause_conflicts() {
        let (_tmp, state) = test_state();
        let c = route_request(
            &state,
            &Method::POST,
            "/containers/create",
            Some("name=old-name"),
            br#"{"Image":"alpine","Cmd":["true"]}"#,
        );
        assert_eq!(c.status(), StatusCode::CREATED);

        // Stopped container cannot be paused or unpaused.
        let p = route_request(&state, &Method::POST, "/containers/old-name/pause", None, &[]);
        assert_eq!(p.status(), StatusCode::CONFLICT);
        let u = route_request(&state, &Method::POST, "/containers/old-name/unpause", None, &[]);
        assert_eq!(u.status(), StatusCode::CONFLICT);

        // Rename stopped container.
        let r = route_request(
            &state,
            &Method::POST,
            "/containers/old-name/rename",
            Some("name=new-name"),
            &[],
        );
        assert_eq!(r.status(), StatusCode::NO_CONTENT);
        assert_eq!(
            route_request(&state, &Method::GET, "/containers/old-name/json", None, &[]).status(),
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            route_request(&state, &Method::GET, "/containers/new-name/json", None, &[]).status(),
            StatusCode::OK
        );

        let missing = route_request(
            &state,
            &Method::POST,
            "/containers/nope/rename",
            Some("name=other"),
            &[],
        );
        assert_eq!(missing.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn volumes_create_list_inspect_delete_roundtrip() {
        let (_tmp, state) = test_state();

        let empty = route_request(&state, &Method::GET, "/volumes", None, &[]);
        assert_eq!(empty.status(), StatusCode::OK);
        let ej: serde_json::Value = serde_json::from_slice(&body_bytes(empty).await).unwrap();
        assert_eq!(ej["Volumes"].as_array().unwrap().len(), 0);

        let create = route_request(
            &state,
            &Method::POST,
            "/volumes/create",
            None,
            br#"{"Name":"appdata","Driver":"local"}"#,
        );
        assert_eq!(create.status(), StatusCode::CREATED);
        let cj: serde_json::Value = serde_json::from_slice(&body_bytes(create).await).unwrap();
        assert_eq!(cj["Name"], "appdata");
        assert_eq!(cj["Driver"], "local");

        let dup = route_request(
            &state,
            &Method::POST,
            "/volumes/create",
            None,
            br#"{"Name":"appdata"}"#,
        );
        assert_eq!(dup.status(), StatusCode::CONFLICT);

        let insp = route_request(&state, &Method::GET, "/volumes/appdata", None, &[]);
        assert_eq!(insp.status(), StatusCode::OK);

        let list = route_request(&state, &Method::GET, "/volumes", None, &[]);
        let lj: serde_json::Value = serde_json::from_slice(&body_bytes(list).await).unwrap();
        assert_eq!(lj["Volumes"].as_array().unwrap().len(), 1);

        let del = route_request(&state, &Method::DELETE, "/volumes/appdata", None, &[]);
        assert_eq!(del.status(), StatusCode::NO_CONTENT);

        let gone = route_request(&state, &Method::GET, "/volumes/appdata", None, &[]);
        assert_eq!(gone.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn networks_create_list_inspect_delete_roundtrip() {
        let (_tmp, state) = test_state();

        let empty = route_request(&state, &Method::GET, "/networks", None, &[]);
        assert_eq!(empty.status(), StatusCode::OK);
        let ej: serde_json::Value = serde_json::from_slice(&body_bytes(empty).await).unwrap();
        assert_eq!(ej.as_array().unwrap().len(), 0);

        let create = route_request(
            &state,
            &Method::POST,
            "/networks/create",
            None,
            br#"{"Name":"appnet","Driver":"bridge","Labels":{"env":"dev"}}"#,
        );
        assert_eq!(create.status(), StatusCode::CREATED);
        let cj: serde_json::Value = serde_json::from_slice(&body_bytes(create).await).unwrap();
        let net_id = cj["Id"].as_str().unwrap();

        let dup = route_request(
            &state,
            &Method::POST,
            "/networks/create",
            None,
            br#"{"Name":"appnet"}"#,
        );
        assert_eq!(dup.status(), StatusCode::CONFLICT);

        let by_name = route_request(&state, &Method::GET, "/networks/appnet", None, &[]);
        assert_eq!(by_name.status(), StatusCode::OK);
        let by_id = route_request(&state, &Method::GET, &format!("/networks/{net_id}"), None, &[]);
        assert_eq!(by_id.status(), StatusCode::OK);

        let list = route_request(&state, &Method::GET, "/networks", None, &[]);
        let lj: serde_json::Value = serde_json::from_slice(&body_bytes(list).await).unwrap();
        assert_eq!(lj.as_array().unwrap().len(), 1);
        assert_eq!(lj[0]["Labels"]["env"], "dev");

        let del = route_request(&state, &Method::DELETE, "/networks/appnet", None, &[]);
        assert_eq!(del.status(), StatusCode::NO_CONTENT);

        let gone = route_request(&state, &Method::GET, "/networks/appnet", None, &[]);
        assert_eq!(gone.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn container_routes_reject_path_traversal_ids() {
        let (_tmp, state) = test_state();
        let bad = "..%2f..%2ffoo";
        for (method, path) in [
            (Method::GET, format!("/containers/{bad}/json")),
            (Method::POST, format!("/containers/{bad}/start")),
            (Method::POST, format!("/containers/{bad}/restart")),
            (Method::POST, format!("/containers/{bad}/pause")),
            (Method::POST, format!("/containers/{bad}/unpause")),
            (Method::POST, format!("/containers/{bad}/rename")),
            (Method::POST, format!("/containers/{bad}/stop")),
            (Method::POST, format!("/containers/{bad}/kill")),
            (Method::GET, format!("/containers/{bad}/logs")),
            (Method::POST, format!("/containers/{bad}/exec")),
            (Method::POST, format!("/containers/{bad}/wait")),
            (Method::DELETE, format!("/containers/{bad}")),
        ] {
            let resp = route_request(&state, &method, &path, Some("name=safe"), &[]);
            assert_eq!(
                resp.status(),
                StatusCode::BAD_REQUEST,
                "expected 400 for {method} {path}"
            );
        }
    }

    #[tokio::test]
    async fn read_body_limited_enforces_payload_limit() {
        let ok = read_body_limited(Full::new(Bytes::from_static(b"1234")), 4).await;
        assert_eq!(ok.unwrap(), Bytes::from_static(b"1234"));

        let err = read_body_limited(Full::new(Bytes::from_static(b"12345")), 4)
            .await
            .unwrap_err();
        assert_eq!(err.0, StatusCode::PAYLOAD_TOO_LARGE);
    }

    #[test]
    fn dir_size_bytes_skips_symlinks() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = tmp.path().join("img");
        let outside = tmp.path().join("outside");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(root.join("file.bin"), vec![0u8; 17]).unwrap();
        let big_file = outside.join("big.bin");
        std::fs::write(&big_file, vec![0u8; 4096]).unwrap();

        std::os::unix::fs::symlink(&big_file, root.join("link_to_file")).unwrap();
        std::os::unix::fs::symlink(&outside, root.join("link_to_dir")).unwrap();
        std::os::unix::fs::symlink(&root, root.join("self_loop")).unwrap();

        assert_eq!(dir_size_bytes(&root), 17);
    }

    #[tokio::test]
    async fn execs_cap_evicts_oldest_completed_first() {
        let (_tmp, state) = test_state();
        let create_c = route_request(
            &state,
            &Method::POST,
            "/containers/create",
            Some("name=cap-demo"),
            br#"{"Image":"alpine","Cmd":["sh"]}"#,
        );
        assert_eq!(create_c.status(), StatusCode::CREATED);

        {
            let mut map = state.execs.lock().unwrap();
            for i in 0..MAX_EXEC_RECORDS {
                let id = format!("seed-{i}");
                let (running, exit_code) = if i == 0 {
                    (true, None)
                } else {
                    (false, Some(0))
                };
                map.insert(
                    id.clone(),
                    ExecRecord {
                        id,
                        container_id: "cap-demo".to_string(),
                        cmd: vec!["true".to_string()],
                        env: Vec::new(),
                        working_dir: String::new(),
                        user: String::new(),
                        tty: false,
                        attach_stdout: false,
                        attach_stderr: false,
                        running,
                        exit_code,
                        created_seq: i as u64,
                    },
                );
            }
            assert_eq!(map.len(), MAX_EXEC_RECORDS);
        }

        let resp = route_request(
            &state,
            &Method::POST,
            "/containers/cap-demo/exec",
            None,
            br#"{"Cmd":["echo","hi"]}"#,
        );
        assert_eq!(resp.status(), StatusCode::CREATED);

        let map = state.execs.lock().unwrap();
        assert_eq!(map.len(), MAX_EXEC_RECORDS);
        assert!(map.contains_key("seed-0"), "active exec should be kept");
        assert!(
            !map.contains_key("seed-1"),
            "oldest completed exec should be evicted"
        );
    }

    #[tokio::test]
    async fn events_stream_preserves_distinct_events_with_same_timestamp() {
        let (_tmp, state) = test_state();
        let state = Arc::new(state);
        let ts_sec = now_unix();
        let ts_ns = ts_sec * 1_000_000_000 + 123;
        let seq1 = EVENT_SEQ.fetch_add(1, Ordering::Relaxed);
        let seq2 = EVENT_SEQ.fetch_add(1, Ordering::Relaxed);

        let ev1 = DockerEvent {
            event_type: "container".to_string(),
            action: "create".to_string(),
            actor: serde_json::json!({ "ID": "same-ns", "Attributes": {} }),
            time: ts_sec,
            time_nano: ts_ns,
            seq: seq1,
        };
        let ev2 = DockerEvent {
            event_type: "container".to_string(),
            action: "start".to_string(),
            actor: serde_json::json!({ "ID": "same-ns", "Attributes": {} }),
            time: ts_sec,
            time_nano: ts_ns,
            seq: seq2,
        };

        state.events.lock().unwrap().push_back(ev1);

        let future_until = ts_sec + 2;
        let query = format!("until={future_until}");
        let resp = handle_events_stream(Arc::clone(&state), Some(&query)).await;
        assert_eq!(resp.status(), StatusCode::OK);

        let emitter = Arc::clone(&state);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            let _ = emitter.events_tx.send(ev2);
        });

        let collected = tokio::time::timeout(
            Duration::from_secs(5),
            resp.into_body().collect(),
        )
        .await
        .expect("events stream timed out")
        .unwrap()
        .to_bytes();
        let text = String::from_utf8(collected.to_vec()).unwrap();
        let events: Vec<serde_json::Value> = text
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(events.len(), 2);
        assert_eq!(events[0]["Action"], "create");
        assert_eq!(events[1]["Action"], "start");
        assert!(events[0].get("seq").is_none());
    }

    #[test]
    fn volume_create_rejects_overlong_name_with_400() {
        let (_dir, state) = test_state();
        let long_name = "v".repeat(300);
        let body = serde_json::json!({ "Name": long_name }).to_string();
        let resp = route_request(&state, &Method::POST, "/volumes/create", None, body.as_bytes());
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }
}
