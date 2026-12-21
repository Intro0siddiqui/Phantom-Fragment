//! Socket-based Warm Fragment Daemon
//!
//! This module implements a secure, socket-based daemon for warm fragment execution.
//! It replaces the insecure shell-script based daemon with proper:
//! - Unix socket IPC (no polling, event-driven)
//! - Safe command execution (no eval/command injection)
//! - Proper cgroup integration (applied before exec)
//! - Resource cleanup (cgroups removed on exit)
//!
//! Architecture:
//! ```text
//! ┌─────────────────┐     Unix Socket      ┌──────────────────┐
//! │  Client        │ ◄──────────────────► │  Warm Daemon     │
//! │  (phantom run) │  [length:4][type:1]  │  (this module)   │
//! └─────────────────┘  [payload...]        └──────────────────┘
//!                                              │
//!                                              ▼
//!                                   ┌──────────────────┐
//!                                   │  Child Process   │
//!                                   │  (with cgroups)  │
//!                                   └──────────────────┘
//! ```

use crate::session::{SessionMeta, SessionState, SessionStore};
use anyhow::{Context, Result};
use std::collections::{HashMap, VecDeque};
use std::fs;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd, RawFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use std::time::Instant;

use cgroups_rs::CgroupManager;
use execution_rs::HardwareProfile;
use nix::sys::signal::{Signal, kill};
use nix::unistd::{ForkResult, Pid, execvp, fork};
use std::ffi::CString;

use crate::engine::sandbox::{
    ChildPolicy, apply_child_landlock, drop_child_capabilities, resolve_child_policy,
    write_proc_file,
};
use crate::layer::{ChildLayer, LayerKind};

// SAFETY: libc is required for signal masking before fork to prevent race conditions
// where signals are delivered to the child before it can set up signal handlers.
use libc;

/// Magic number for protocol validation
const PROTOCOL_MAGIC: u32 = 0x50484E54; // "PHNT"
/// Protocol version
pub const PROTOCOL_VERSION: u8 = 2;

/// Size of the fixed message header: [magic:4][version:1][type:1][length:4]
const HEADER_SIZE: usize = 10;

/// Reserved environment variable that carries the security-profile name.
///
/// `ExecRequest` has no profile field and the v1 wire format must not change,
/// so the client piggybacks the name on the existing env map. The daemon reads
/// it, strips it from the child environment and resolves it through
/// `crate::config`. This is a temporary v1-compatible carrier; `ExecV2` gets a
/// real field (see `docs/architecture/components/warm-exec-v2.md`).
pub const PROFILE_ENV: &str = "PHANTOM_PROFILE";

/// Marker prefix for a pool/profile mismatch in an error response.
///
/// The client must treat this as fatal instead of falling back to cold: a
/// mismatch means the caller explicitly asked for a profile the pool was not
/// built with, and running the command through another engine would silently
/// answer a different question. The marker keeps the v1 payload unchanged.
pub const PROFILE_MISMATCH_MARKER: &str = "warm profile mismatch:";

/// `prctl(2)` options that `libc` does not export for linux-gnu.
const PR_SET_PDEATHSIG: libc::c_int = 1;

/// Fixed descriptor the mother keeps its daemon socketpair end on.
///
/// Everything except 0/1/2 is closed in the mother before the sandbox is
/// applied, so the mother end is moved here and the fd number is deterministic
/// for the rest of the process lifetime.
const MOTHER_SOCKET_FD: RawFd = 3;

/// Fixed descriptor for the host `/dev/null` the mother opens before
/// `chroot(2)`. The image rootfs is not guaranteed to contain one, and every
/// exec child redirects 0/1/2 from it.
const MOTHER_DEVNULL_FD: RawFd = 4;

/// Upper bound for a single message payload.
///
/// The length field is attacker-controlled, so it must never be trusted when
/// allocating a buffer. 1 MiB is far above anything the warm daemon needs
/// (exec requests are a few KiB at most) while keeping a malformed or
/// malicious peer from forcing a multi-gigabyte allocation.
const MAX_MESSAGE_SIZE: usize = 1024 * 1024;

/// Message types
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageType {
    Exec = 0x01,
    ExecResponse = 0x02,
    Shutdown = 0x03,
    HealthCheck = 0x04,
    HealthResponse = 0x05,
    GetMetrics = 0x06,
    MetricsResponse = 0x07,
    /// One-byte payload: the signal number to deliver to the running command.
    /// Sent by the client when the user interrupts a warm run.
    Signal = 0x08,
    Attach = 0x09,
    Detach = 0x0A,
    SessionList = 0x0B,
    SessionListResponse = 0x0C,
    Resize = 0x0D,
    Freeze = 0x0E,
    Unfreeze = 0x0F,
    Error = 0xFF,
}

impl From<u8> for MessageType {
    fn from(value: u8) -> Self {
        match value {
            0x01 => MessageType::Exec,
            0x02 => MessageType::ExecResponse,
            0x03 => MessageType::Shutdown,
            0x04 => MessageType::HealthCheck,
            0x05 => MessageType::HealthResponse,
            0x06 => MessageType::GetMetrics,
            0x07 => MessageType::MetricsResponse,
            0x08 => MessageType::Signal,
            0x09 => MessageType::Attach,
            0x0A => MessageType::Detach,
            0x0B => MessageType::SessionList,
            0x0C => MessageType::SessionListResponse,
            0x0D => MessageType::Resize,
            0x0E => MessageType::Freeze,
            0x0F => MessageType::Unfreeze,
            0xFF => MessageType::Error,
            _ => MessageType::Error,
        }
    }
}

/// Execution request payload
#[derive(Debug, Clone)]
pub struct ExecRequest {
    pub command: String,
    pub args: Vec<String>,
    pub env: HashMap<String, String>,
    pub cwd: Option<String>,
    pub hardware_profile: Option<HardwareProfile>,
    pub session: Option<String>,
    pub freeze_after: Option<u64>,
    pub detach: bool,
}

/// Execution response payload
#[derive(Debug, Clone)]
pub struct ExecResponse {
    pub exit_code: i32,
    pub pid: u32,
    pub error: Option<String>,
}

/// Health status for the warm daemon
/// Tracks daemon uptime, request metrics, and cgroup status
#[derive(Debug, Clone)]
pub struct HealthStatus {
    /// Daemon uptime in seconds
    pub uptime_secs: u64,
    /// Total requests handled since startup
    pub total_requests: u64,
    /// Number of failed requests
    pub failed_requests: u64,
    /// Average response time in milliseconds
    pub avg_response_time_ms: f64,
    /// Current number of active child processes
    pub active_children: usize,
    /// Cgroup status (true if cgroups are active and functioning)
    pub cgroup_active: bool,
    /// Daemon PID
    pub daemon_pid: u32,
}

impl HealthStatus {
    pub fn new() -> Self {
        Self {
            uptime_secs: 0,
            total_requests: 0,
            failed_requests: 0,
            avg_response_time_ms: 0.0,
            active_children: 0,
            cgroup_active: false,
            daemon_pid: 0,
        }
    }
}

impl Default for HealthStatus {
    fn default() -> Self {
        Self::new()
    }
}

/// Metrics response payload for GetMetrics request
/// Contains detailed metrics in a format suitable for Prometheus export
#[derive(Debug, Clone)]
pub struct MetricsResponse {
    /// Uptime in seconds
    pub uptime_secs: u64,
    /// Total requests handled
    pub total_requests: u64,
    /// Failed requests count
    pub failed_requests: u64,
    /// Successful requests count
    pub successful_requests: u64,
    /// Average response time in milliseconds
    pub avg_response_time_ms: f64,
    /// Current active children count
    pub active_children: usize,
    /// Cgroup active status
    pub cgroup_active: bool,
    /// Prometheus-formatted metrics string
    pub prometheus_metrics: String,
}

/// Default capacity for session output scrollback: 64 KiB.
pub const RING_BUFFER_CAPACITY: usize = 64 * 1024;

/// Bounded in-memory ring buffer for session stdout/stderr scrollback.
/// Scrollback is bounded to 64 KiB and older output is discarded; no log file is retained.
#[derive(Debug, Clone)]
pub struct RingBuffer {
    buf: VecDeque<u8>,
    capacity: usize,
}

impl RingBuffer {
    pub fn new(capacity: usize) -> Self {
        Self {
            buf: VecDeque::with_capacity(capacity),
            capacity,
        }
    }

    pub fn push(&mut self, data: &[u8]) {
        for &b in data {
            if self.buf.len() == self.capacity {
                self.buf.pop_front();
            }
            self.buf.push_back(b);
        }
    }

    pub fn to_vec(&self) -> Vec<u8> {
        let (s1, s2) = self.buf.as_slices();
        let mut out = Vec::with_capacity(s1.len() + s2.len());
        out.extend_from_slice(s1);
        out.extend_from_slice(s2);
        out
    }
}

/// Active session running within this daemon instance.
#[allow(dead_code)]
pub struct ActiveSession {
    pub name: String,
    pub command_pid: u32,
    pub command_pid_is_host: bool,
    pub mother_pid: nix::unistd::Pid,
    pub mother_cgroup: Option<CgroupManager>,
    pub pty_master: Arc<OwnedFd>,
    pub ring_buffer: Arc<Mutex<RingBuffer>>,
    pub is_attached: bool,
    pub freeze_after: Option<u64>,
    pub last_detached: Option<Instant>,
    pub exit_code: Option<i32>,
    pub image: String,
    pub profile: Option<String>,
    pub is_frozen: bool,
    pub client_relay: Option<UnixStream>,
    pub exit_tx: Option<std::sync::mpsc::SyncSender<i32>>,
}

/// Binary message format:
/// [magic:4][version:1][type:1][length:4][payload:length]
#[derive(Debug, Clone)]
pub struct Message {
    pub msg_type: MessageType,
    pub payload: Vec<u8>,
}

impl Message {
    pub fn new(msg_type: MessageType, payload: Vec<u8>) -> Self {
        Self { msg_type, payload }
    }

    pub fn serialize(&self) -> Result<Vec<u8>> {
        if self.payload.len() > MAX_MESSAGE_SIZE {
            anyhow::bail!(
                "Message payload too large: {} bytes (max {})",
                self.payload.len(),
                MAX_MESSAGE_SIZE
            );
        }

        let mut buf = Vec::with_capacity(HEADER_SIZE + self.payload.len());
        buf.extend_from_slice(&PROTOCOL_MAGIC.to_le_bytes());
        buf.push(PROTOCOL_VERSION);
        buf.push(self.msg_type as u8);
        buf.extend_from_slice(&(self.payload.len() as u32).to_le_bytes());
        buf.extend_from_slice(&self.payload);
        Ok(buf)
    }

    /// Decode a message from an in-memory buffer.
    ///
    /// Kept for protocol completeness and tests; the daemon and client read
    /// frames through [`read_message`], which validates before allocating.
    #[allow(dead_code)]
    pub fn deserialize(data: &[u8]) -> Result<Self> {
        if data.len() < HEADER_SIZE {
            anyhow::bail!("Message too short");
        }

        let magic = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
        if magic != PROTOCOL_MAGIC {
            anyhow::bail!("Invalid protocol magic");
        }

        let version = data[4];
        if version != PROTOCOL_VERSION {
            anyhow::bail!("Unsupported protocol version: {}", version);
        }

        let msg_type = MessageType::from(data[5]);
        let length = u32::from_le_bytes([data[6], data[7], data[8], data[9]]) as usize;

        if length > MAX_MESSAGE_SIZE {
            anyhow::bail!(
                "Message payload length {} exceeds maximum {}",
                length,
                MAX_MESSAGE_SIZE
            );
        }

        if data.len() < HEADER_SIZE + length {
            anyhow::bail!("Incomplete message payload");
        }

        let payload = data[HEADER_SIZE..HEADER_SIZE + length].to_vec();
        Ok(Self { msg_type, payload })
    }
}

/// Read and validate a complete message from a stream.
///
/// This is the single framing entry point used by both the daemon and the
/// client. The header is validated (magic, version, bounded length) *before*
/// the payload buffer is allocated, so a truncated header, a protocol
/// mismatch, or an absurd length can never trigger a huge allocation or an
/// out-of-bounds read. `read_exact` loops internally, so partial reads are
/// handled correctly.
pub fn read_message<R: Read>(reader: &mut R) -> Result<Message> {
    let mut header = [0u8; HEADER_SIZE];
    reader
        .read_exact(&mut header)
        .context("Failed to read message header")?;

    let magic = u32::from_le_bytes([header[0], header[1], header[2], header[3]]);
    if magic != PROTOCOL_MAGIC {
        anyhow::bail!("Invalid protocol magic: 0x{:08X}", magic);
    }

    if header[4] != PROTOCOL_VERSION {
        anyhow::bail!("Unsupported protocol version: {}", header[4]);
    }

    let length = u32::from_le_bytes([header[6], header[7], header[8], header[9]]) as usize;
    if length > MAX_MESSAGE_SIZE {
        anyhow::bail!(
            "Message payload length {} exceeds maximum {}",
            length,
            MAX_MESSAGE_SIZE
        );
    }

    let mut payload = vec![0u8; length];
    reader
        .read_exact(&mut payload)
        .context("Failed to read message payload")?;

    Ok(Message {
        msg_type: MessageType::from(header[5]),
        payload,
    })
}

/// Write a framed message to a stream.
///
/// `write_all` loops internally, so short writes are handled correctly.
pub fn write_message<W: Write>(writer: &mut W, message: &Message) -> Result<()> {
    let data = message.serialize()?;
    writer.write_all(&data).context("Failed to write message")?;
    Ok(())
}

/// Maximum number of descriptors that may travel with a single frame.
///
/// A warm exec needs three (stdin, stdout, stderr); the extra slot leaves room
/// for a future control channel without changing the transport.
pub const MAX_FDS_PER_MESSAGE: usize = 4;

/// Send a framed message and, optionally, pass descriptors with it.
///
/// The frame is sent in one `sendmsg(2)` so the ancillary data is attached to
/// its first byte. The receiving side must use [`read_message_with_fds`] or the
/// descriptors are dropped (the kernel closes them with the receiving process).
pub fn write_message_with_fds(stream: &UnixStream, message: &Message, fds: &[RawFd]) -> Result<()> {
    if fds.len() > MAX_FDS_PER_MESSAGE {
        anyhow::bail!(
            "Refusing to attach {} descriptors (max {})",
            fds.len(),
            MAX_FDS_PER_MESSAGE
        );
    }

    let data = message.serialize()?;
    let mut sent = 0usize;

    while sent < data.len() {
        let iov = libc::iovec {
            // SAFETY: the pointer is only read by the kernel during sendmsg and
            // `data` outlives the call.
            iov_base: data[sent..].as_ptr() as *mut libc::c_void,
            iov_len: data.len() - sent,
        };
        let mut hdr: libc::msghdr = unsafe { std::mem::zeroed() };
        hdr.msg_iov = &iov as *const libc::iovec as *mut libc::iovec;
        hdr.msg_iovlen = 1;

        // The control buffer must stay alive until sendmsg returns. It is
        // built empty unless this is the first chunk and fds were requested.
        let payload_len = std::mem::size_of_val(fds);
        let mut control: Vec<u8> = if !fds.is_empty() && sent == 0 {
            // SAFETY: CMSG_SPACE is a pure arithmetic helper.
            let space = unsafe { libc::CMSG_SPACE(payload_len as u32) } as usize;
            vec![0u8; space]
        } else {
            Vec::new()
        };

        if !control.is_empty() {
            hdr.msg_control = control.as_mut_ptr() as *mut libc::c_void;
            hdr.msg_controllen = control.len();

            // SAFETY: the buffer was sized with CMSG_SPACE for this payload.
            unsafe {
                let cmsg = libc::CMSG_FIRSTHDR(&hdr);
                if cmsg.is_null() {
                    anyhow::bail!("Failed to build SCM_RIGHTS control message");
                }
                (*cmsg).cmsg_level = libc::SOL_SOCKET;
                (*cmsg).cmsg_type = libc::SCM_RIGHTS;
                (*cmsg).cmsg_len = libc::CMSG_LEN(payload_len as u32) as usize;
                std::ptr::copy_nonoverlapping(
                    fds.as_ptr() as *const u8,
                    libc::CMSG_DATA(cmsg),
                    payload_len,
                );
            }
        }

        // SAFETY: a valid msghdr over live buffers.
        let n = unsafe { libc::sendmsg(stream.as_raw_fd(), &hdr, 0) };
        if n < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err).context("Failed to send message");
        }
        sent += n as usize;
    }

    Ok(())
}

/// Read a framed message and collect any descriptors sent with it.
///
/// Descriptors are received with `MSG_CMSG_CLOEXEC`, so an exec in this process
/// can never inherit them by accident. The caller owns the returned fds and must
/// close them.
pub fn read_message_with_fds(stream: &UnixStream, fds: &mut Vec<RawFd>) -> Result<Message> {
    let mut header = [0u8; HEADER_SIZE];
    let mut control = vec![0u8; 256];

    let mut iov = libc::iovec {
        iov_base: header.as_mut_ptr() as *mut libc::c_void,
        iov_len: HEADER_SIZE,
    };
    let mut hdr: libc::msghdr = unsafe { std::mem::zeroed() };
    hdr.msg_iov = &mut iov as *mut libc::iovec;
    hdr.msg_iovlen = 1;
    hdr.msg_control = control.as_mut_ptr() as *mut libc::c_void;
    hdr.msg_controllen = control.len();

    // MSG_WAITALL blocks until the full header arrives, so a short read here is
    // a real framing error rather than a partial one.
    let n = loop {
        let rc = unsafe {
            libc::recvmsg(
                stream.as_raw_fd(),
                &mut hdr,
                libc::MSG_WAITALL | libc::MSG_CMSG_CLOEXEC,
            )
        };
        if rc < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        break rc;
    };
    if n < 0 {
        return Err(std::io::Error::last_os_error()).context("Failed to read message header");
    }

    let fds_start = fds.len();
    // SAFETY: the control buffer was filled by the kernel; CMSG_* walk it within
    // msg_controllen.
    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(&hdr);
        while !cmsg.is_null() {
            if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_RIGHTS {
                let base = libc::CMSG_LEN(0) as usize;
                let count = ((*cmsg).cmsg_len.saturating_sub(base)) / std::mem::size_of::<RawFd>();
                let data = libc::CMSG_DATA(cmsg) as *const RawFd;
                for i in 0..count {
                    fds.push(*data.add(i));
                }
            }
            cmsg = libc::CMSG_NXTHDR(&hdr, cmsg);
        }
    }

    if (n as usize) < HEADER_SIZE {
        close_fds(&fds.split_off(fds_start));
        anyhow::bail!("Short message header: {} bytes", n);
    }

    let magic = u32::from_le_bytes([header[0], header[1], header[2], header[3]]);
    if magic != PROTOCOL_MAGIC {
        close_fds(&fds.split_off(fds_start));
        anyhow::bail!("Invalid protocol magic: 0x{:08X}", magic);
    }
    if header[4] != PROTOCOL_VERSION {
        close_fds(&fds.split_off(fds_start));
        if header[4] == 1 {
            let _ = send_v1_error(
                stream,
                "Protocol version 1 is unsupported; please upgrade client",
            );
        }
        anyhow::bail!("Unsupported protocol version: {}", header[4]);
    }

    let length = u32::from_le_bytes([header[6], header[7], header[8], header[9]]) as usize;
    if length > MAX_MESSAGE_SIZE {
        close_fds(&fds.split_off(fds_start));
        anyhow::bail!(
            "Message payload length {} exceeds maximum {}",
            length,
            MAX_MESSAGE_SIZE
        );
    }

    let mut payload = vec![0u8; length];
    if length > 0 {
        if let Err(e) = (&*stream).read_exact(&mut payload) {
            close_fds(&fds.split_off(fds_start));
            return Err(e).context("Failed to read message payload");
        }
    }

    Ok(Message {
        msg_type: MessageType::from(header[5]),
        payload,
    })
}

/// Close a set of received descriptors, ignoring errors.
pub(crate) fn close_fds(fds: &[RawFd]) {
    for fd in fds {
        // The caller owns these descriptors; closing an already-closed fd
        // returns EBADF, which is ignored.
        let _ = nix::unistd::close(*fd);
    }
}

/// Bounds-checked reader for the length-prefixed exec payload.
///
/// Every field is validated against the remaining payload before it is
/// sliced, so malformed input produces an `Err` instead of a panic.
struct PayloadReader<'a> {
    data: &'a [u8],
    offset: usize,
}

impl<'a> PayloadReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, offset: 0 }
    }

    fn take(&mut self, len: usize, what: &str) -> Result<&'a [u8]> {
        let end = self
            .offset
            .checked_add(len)
            .context("Payload field length overflow")?;
        if end > self.data.len() {
            anyhow::bail!(
                "Malformed payload: {} needs {} byte(s) at offset {} but only {} remain",
                what,
                len,
                self.offset,
                self.data.len().saturating_sub(self.offset)
            );
        }
        let slice = &self.data[self.offset..end];
        self.offset = end;
        Ok(slice)
    }

    fn read_u8(&mut self, what: &str) -> Result<u8> {
        Ok(self.take(1, what)?[0])
    }

    fn read_u16(&mut self, what: &str) -> Result<u16> {
        let bytes = self.take(2, what)?;
        Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
    }

    fn read_u32(&mut self, what: &str) -> Result<u32> {
        let bytes = self.take(4, what)?;
        Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn read_u64(&mut self, what: &str) -> Result<u64> {
        let bytes = self.take(8, what)?;
        Ok(u64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]))
    }

    fn read_string(&mut self, what: &str) -> Result<String> {
        let len = self.read_u16(&format!("{} length", what))? as usize;
        let bytes = self.take(len, what)?;
        Ok(String::from_utf8_lossy(bytes).to_string())
    }
}

/// Parse an exec payload along with an optional trailing 8-byte little-endian
/// request ID used on the internal daemon↔mother socket for pipelined
/// request/response demultiplexing.
fn parse_exec_request_with_id(payload: &[u8]) -> Result<(ExecRequest, Option<u64>)> {
    let mut reader = PayloadReader::new(payload);

    let command = reader.read_string("command")?;

    let args_count = reader.read_u8("args count")? as usize;
    let mut args = Vec::with_capacity(args_count);
    for _ in 0..args_count {
        args.push(reader.read_string("argument")?);
    }

    let env_count = reader.read_u8("env count")? as usize;
    let mut env = HashMap::new();
    for _ in 0..env_count {
        let key = reader.read_string("env key")?;
        let val = reader.read_string("env value")?;
        env.insert(key, val);
    }

    let cwd = {
        let cwd = reader.read_string("cwd")?;
        if cwd.is_empty() { None } else { Some(cwd) }
    };

    let has_profile = reader.read_u8("profile flag")? != 0;
    let hardware_profile = if has_profile {
        // Read profile: [cpu_count:4][memory_mb:4]
        let cpu_count = reader.read_u32("cpu count")? as usize;
        let memory_mb = reader.read_u32("memory mb")? as usize;
        Some(HardwareProfile {
            cpu_affinity: None,
            numa_node: None,
            cpu_count,
            memory_mb,
        })
    } else {
        if reader.data.len().saturating_sub(reader.offset) >= 8 {
            let _ = reader.read_u32("dummy cpu count")?;
            let _ = reader.read_u32("dummy memory mb")?;
        }
        None
    };

    let (session, freeze_after, detach) = if reader.offset < reader.data.len() {
        let has_session = reader.read_u8("has_session")? != 0;
        let session = if has_session {
            Some(reader.read_string("session")?)
        } else {
            None
        };
        let has_freeze = reader.read_u8("has_freeze")? != 0;
        let freeze_after = if has_freeze {
            Some(reader.read_u64("freeze_after")?)
        } else {
            None
        };
        let detach = reader.read_u8("detach")? != 0;
        (session, freeze_after, detach)
    } else {
        (None, None, false)
    };

    let req_id = if reader.data.len().saturating_sub(reader.offset) >= 8 {
        Some(reader.read_u64("req_id")?)
    } else {
        None
    };

    Ok((
        ExecRequest {
            command,
            args,
            env,
            cwd,
            hardware_profile,
            session,
            freeze_after,
            detach,
        },
        req_id,
    ))
}

/// Parse the v1 exec payload into an [`ExecRequest`].
///
/// Shared by the daemon (client frames) and the mother (daemon frames) so both
/// sides agree on the wire format. All reads go through [`PayloadReader`]: a
/// truncated or malformed payload is rejected instead of panicking.
fn parse_exec_request(payload: &[u8]) -> Result<ExecRequest> {
    parse_exec_request_with_id(payload).map(|(req, _)| req)
}

/// Warm fragment daemon configuration
#[derive(Debug, Clone)]
pub struct DaemonConfig {
    pub socket_path: PathBuf,
    pub rootfs_path: PathBuf,
    pub hardware_profile: Option<HardwareProfile>,
    /// Port for Prometheus metrics endpoint (default: 9090)
    pub metrics_port: u16,
    /// Security profile the mother is sandboxed with at pool-fill time.
    ///
    /// The profile is a property of the pool: a request carrying a different
    /// `PHANTOM_PROFILE` is refused rather than run with weaker confinement.
    pub security_profile: String,
    /// Name reserved for named-mother selection (next increment).
    ///
    /// Stored now so the pool metadata and future `--mother` selection have a
    /// stable identity; today it defaults to the security profile name.
    pub mother_name: String,
    pub image: String,
    pub max_sessions: usize,
    /// Where per-session writable layers live (`<base>/layers` by default).
    pub layers_path: PathBuf,
}

/// Running child process tracking
pub(crate) struct ChildProcess {
    cgroup: Option<CgroupManager>,
}

/// Everything the mother needs to apply its sandbox, resolved in the parent
/// before `fork(2)`.
///
/// The daemon is multi-threaded, so the forked child must not depend on
/// allocator state it cannot guarantee. Profile lookup, cgroup creation and
/// every path/mapping string are prepared here; the child only performs the
/// syscall sequence and the unavoidable allocations inside `libseccomp` and
/// Landlock.
struct MotherSetup {
    policy: ChildPolicy,
    /// `/sys/fs/cgroup/<mother>/cgroup.procs`, if the cgroup was created.
    cgroup_procs: Option<CString>,
    /// Image root, as a C string for `chroot(2)`.
    rootfs: CString,
    /// Per-mother writable layer. When present, the merged directory becomes
    /// the root instead of the shared image.
    layer: Option<ChildLayer>,
    /// The path that becomes `/`, on the host side: the layer's merged
    /// directory or the image root. Used for mount-point mkdir before chroot.
    root_host: PathBuf,
    /// `"<uid> <uid> 1"` for `/proc/self/uid_map`.
    uid_map: CString,
    /// `"<gid> <gid> 1"` for `/proc/self/gid_map`.
    gid_map: CString,
    /// Highest capability number, read before the chroot hides procfs.
    last_cap: libc::c_int,
}

impl MotherSetup {
    /// Resolve everything the forked mother needs.
    ///
    /// `layer` is `(root, kind)`: the writable layer that becomes the mother's
    /// root. It is built here, before the fork, so the child only mounts and
    /// chroots. A missing image or a `/` rootfs (direct mode) means no layer and
    /// the image root is used as before.
    fn prepare(
        config: &DaemonConfig,
        cgroup_name: &str,
        layer: Option<(PathBuf, LayerKind)>,
    ) -> Result<(Self, Option<CgroupManager>)> {
        let policy = resolve_child_policy(&config.security_profile)?;

        let (layer, root_host) = match layer {
            Some((root, kind)) if config.rootfs_path != Path::new("/") => {
                let paths = crate::layer::prepare(root, config.rootfs_path.clone(), kind)
                    .context("Failed to prepare the warm layer")?;
                let child = ChildLayer::new(&paths, kind, !policy.file_write)
                    .context("Failed to describe the warm layer")?;
                (Some(child), paths.merged.clone())
            }
            _ => (None, config.rootfs_path.clone()),
        };

        let mut cgroup_manager = None;
        let mut cgroup_procs = None;

        let name = cgroup_name.to_string();
        let cgroup = CgroupManager::new(&name);
        match cgroup.create() {
            Ok(()) => {
                if let Some(profile) = config.hardware_profile.as_ref() {
                    if profile.memory_mb > 0 {
                        if let Err(e) = cgroup.set_memory_limit(profile.memory_mb as u64) {
                            log::warn!("Failed to set mother memory limit: {:?}", e);
                        }
                    }
                    if profile.cpu_count > 0 {
                        if let Err(e) = cgroup.set_cpu_limit(profile.cpu_count as u64) {
                            log::warn!("Failed to set mother CPU limit: {:?}", e);
                        }
                    }
                }
                cgroup_procs = Some(
                    CString::new(format!("/sys/fs/cgroup/{}/cgroup.procs", name))
                        .context("cgroup path contains a NUL byte")?,
                );
                cgroup_manager = Some(cgroup);
            }
            Err(e) => {
                // Graceful degradation, matching the old per-request path:
                // a host without delegated cgroups must still run warm.
                log::warn!("Failed to create mother cgroup {}: {:?}", name, e);
            }
        }

        let uid = nix::unistd::getuid().as_raw();
        let gid = nix::unistd::getgid().as_raw();

        let last_cap = std::fs::read_to_string("/proc/sys/kernel/cap_last_cap")
            .ok()
            .and_then(|s| s.trim().parse::<libc::c_int>().ok())
            .unwrap_or(63);

        Ok((
            Self {
                policy,
                cgroup_procs,
                rootfs: CString::new(config.rootfs_path.to_string_lossy().as_bytes())
                    .context("rootfs path contains a NUL byte")?,
                layer,
                root_host,
                uid_map: CString::new(format!("{} {} 1", uid, uid))
                    .expect("generated uid map cannot contain a NUL byte"),
                gid_map: CString::new(format!("{} {} 1", gid, gid))
                    .expect("generated gid map cannot contain a NUL byte"),
                last_cap,
            },
            cgroup_manager,
        ))
    }
}

/// Close every descriptor above `keep` in the calling process.
///
/// Used by the mother immediately after `fork(2)` so it cannot hold the
/// daemon's listener, metrics socket, or any descriptor inherited from the
/// launcher. `close_range(2)` is one syscall; the loop is a fallback for
/// kernels older than 5.9.
fn close_inherited_fds(keep: RawFd) {
    let first = (keep + 1).max(3) as libc::c_uint;

    // SAFETY: close_range takes two inclusive bounds and flags; closing every
    // fd in the range is exactly the intent here.
    let ret = unsafe { libc::syscall(libc::SYS_close_range, first, libc::c_uint::MAX, 0) };
    if ret == 0 {
        return;
    }

    let mut limit: libc::rlimit = unsafe { std::mem::zeroed() };
    // SAFETY: getrlimit writes into the provided struct.
    let max = if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } == 0
        && limit.rlim_cur != libc::RLIM_INFINITY
    {
        limit.rlim_cur as libc::c_int
    } else {
        1024
    };

    for fd in (keep + 1)..max {
        // SAFETY: closing an fd that may not be open is harmless (EBADF).
        unsafe {
            libc::close(fd);
        }
    }
}

/// Apply the sandbox to the mother process, once, before it starts serving.
///
/// This is the per-request setup previously executed in `execute_command`'s
/// child branch, moved verbatim into the long-lived mother. Every failure is
/// fatal: the caller `_exit(127)`s, so a request can never be served without
/// the profile's confinement.
fn sandbox_mother(config: &DaemonConfig, setup: &MotherSetup) -> ! {
    if let Err(e) = prepare_namespaces(setup) {
        log::error!("warm mother: namespace setup failed: {:#}", e);
        // Fail closed: never serve a request without the sandbox.
        unsafe { libc::_exit(127) };
    }

    // `CLONE_NEWPID` only applies to children, so the process that mounts
    // /proc and serves requests must be a child of this one. That child is
    // PID 1 of the new namespace; this process supervises it and mirrors its
    // exit status, which is what the daemon waits on.
    // SAFETY: fork(2) from a single-threaded child of the daemon.
    match unsafe { fork() } {
        Ok(ForkResult::Child) => {
            // SAFETY: socket EOF on MOTHER_SOCKET_FD handles daemon termination.
            // Do not use PR_SET_PDEATHSIG from multithreaded caller.
            if let Err(e) = enter_root(config, setup) {
                log::error!("warm mother: entering the rootfs failed: {:#}", e);
                unsafe { libc::_exit(127) };
            }
            mother_loop(MOTHER_SOCKET_FD)
        }
        Ok(ForkResult::Parent { child }) => {
            // The supervisor is not the server: it must not keep the protocol
            // channel open, or the daemon would never see EOF.
            // SAFETY: this process owns its copy of the descriptor.
            unsafe {
                libc::close(MOTHER_SOCKET_FD);
            }
            let code = loop {
                match nix::sys::wait::waitpid(child, None) {
                    Ok(nix::sys::wait::WaitStatus::Exited(_, code)) => break code,
                    Ok(nix::sys::wait::WaitStatus::Signaled(_, sig, _)) => break 128 + sig as i32,
                    Ok(_) => continue,
                    Err(nix::errno::Errno::EINTR) => continue,
                    Err(_) => break 127,
                }
            };
            // SAFETY: exiting with the child's status; nothing to unwind.
            unsafe { libc::_exit(code) };
        }
        Err(e) => {
            log::error!("warm mother: fork failed: {}", e);
            unsafe { libc::_exit(127) };
        }
    }
}

/// Namespace and identity setup that must happen before the PID-namespace init
/// exists: user/mount/PID/IPC/UTS namespaces, uid/gid maps, private mounts.
fn prepare_namespaces(setup: &MotherSetup) -> Result<()> {
    // Open the host's /dev/null before the root switch: the image is not
    // guaranteed to have one, and every exec child redirects 0/1/2 from it.
    // The fixed fd number keeps the loop free of bookkeeping.
    // SAFETY: open(2) with a valid C string and flags.
    let null_fd = unsafe { libc::open(c"/dev/null".as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
    if null_fd < 0 {
        anyhow::bail!(
            "Failed to open /dev/null: {}",
            std::io::Error::last_os_error()
        );
    }
    if null_fd != MOTHER_DEVNULL_FD {
        // SAFETY: dup2 with valid descriptors; close the temporary duplicate.
        unsafe {
            if libc::dup2(null_fd, MOTHER_DEVNULL_FD) < 0 {
                anyhow::bail!(
                    "Failed to move /dev/null to fd {}: {}",
                    MOTHER_DEVNULL_FD,
                    std::io::Error::last_os_error()
                );
            }
            libc::close(null_fd);
            libc::fcntl(MOTHER_DEVNULL_FD, libc::F_SETFD, libc::FD_CLOEXEC);
        }
    }

    // Join the cgroup the parent created. The path is precomputed so the
    // child does not have to format a string before the sandbox is applied.
    if let Some(ref procs) = setup.cgroup_procs {
        // SAFETY: open(2) with a valid C string; write "0" (self) to cgroup.procs.
        unsafe {
            let fd = libc::open(procs.as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC);
            if fd >= 0 {
                libc::write(fd, b"0".as_ptr().cast(), 1);
                libc::close(fd);
            }
        }
    }

    // ENFORCE NAMESPACE PURITY
    // A user namespace is required first: without it the daemon (unprivileged
    // uid 1000) has no CAP_SYS_CHROOT/CAP_SYS_ADMIN and both chroot(2) and
    // mount(2) would fail with EPERM. The mount namespace is owned by the new
    // user namespace.
    //
    // The set matches the cold engine (user, mount, PID, IPC, UTS). Without
    // the PID namespace the command would see host pids and procfs could not
    // be mounted at all; without IPC/UTS it would share host semaphores and
    // the host hostname.
    let flags = libc::CLONE_NEWUSER
        | libc::CLONE_NEWNS
        | libc::CLONE_NEWPID
        | libc::CLONE_NEWIPC
        | libc::CLONE_NEWUTS;
    // SAFETY: unshare(2) takes a flag mask.
    if unsafe { libc::unshare(flags) } != 0 {
        anyhow::bail!(
            "unshare(user|mount|pid|ipc|uts) failed: {}",
            std::io::Error::last_os_error()
        );
    }

    // `setgroups` does not exist on older kernels; anything else is fatal
    // because gid_map would then be unusable.
    if let Err(e) = write_proc_file("/proc/self/setgroups", b"deny") {
        if e.kind() != std::io::ErrorKind::NotFound {
            anyhow::bail!("Failed to write /proc/self/setgroups: {}", e);
        }
    }
    if let Err(e) = write_proc_file("/proc/self/uid_map", setup.uid_map.as_bytes()) {
        anyhow::bail!("Failed to write /proc/self/uid_map: {}", e);
    }
    if let Err(e) = write_proc_file("/proc/self/gid_map", setup.gid_map.as_bytes()) {
        anyhow::bail!("Failed to write /proc/self/gid_map: {}", e);
    }

    // Make all mounts private so they do not propagate to the parent.
    // SAFETY: mount(2) with static C strings and no data.
    if unsafe {
        libc::mount(
            std::ptr::null(),
            c"/".as_ptr(),
            std::ptr::null(),
            libc::MS_PRIVATE | libc::MS_REC,
            std::ptr::null(),
        )
    } != 0
    {
        anyhow::bail!(
            "mount(/, MS_PRIVATE|MS_REC) failed: {}",
            std::io::Error::last_os_error()
        );
    }

    Ok(())
}

/// Finish the sandbox as PID 1 of the new namespace and never return.
///
/// The caller must already be inside the new PID namespace: mounting procfs
/// requires the mounting process to belong to it.
fn enter_root(config: &DaemonConfig, setup: &MotherSetup) -> Result<()> {
    // The writable layer is mounted first: the root switch below enters the
    // overlay's merged directory, so anything the mother or its children write
    // lands in the per-mother upper instead of the shared image. This has to
    // happen before chroot(2), because after it the image path is unreachable.
    if let Some(layer) = &setup.layer {
        // SAFETY: inside the new user+mount namespaces, holding CAP_SYS_ADMIN.
        if let Err(step) = unsafe { layer.mount_child() } {
            anyhow::bail!(
                "warm mother: {} failed: {}",
                step,
                std::io::Error::last_os_error()
            );
        }
    }

    let root = match &setup.layer {
        Some(layer) => layer.merged(),
        None => setup.rootfs.as_c_str(),
    };

    // Mount points for the tmpfs mounts below, created through the host path
    // while it is still reachable (after chroot(2) it is not). `create_dir_all`
    // returns quickly when the image already has them.
    for dir in ["proc", "tmp", "run", "var/tmp", "dev/shm"] {
        let _ = fs::create_dir_all(setup.root_host.join(dir));
    }

    // A read-only profile got the image bind-mounted read-only. Sealing must
    // happen before the root switch, while the merged path still resolves on
    // the host side.
    if let Some(layer) = &setup.layer {
        // SAFETY: remounts the bind mount created by `mount_child`.
        if let Err(step) = unsafe { layer.seal_read_only() } {
            anyhow::bail!(
                "warm mother: {} failed: {}",
                step,
                std::io::Error::last_os_error()
            );
        }
    }

    // Enter the image. Everything from here on runs inside the rootfs.
    // SAFETY: chroot(2) with a valid C string prepared in the parent.
    if unsafe { libc::chroot(root.as_ptr()) } != 0 {
        anyhow::bail!(
            "chroot({}) failed: {}",
            config.rootfs_path.display(),
            std::io::Error::last_os_error()
        );
    }

    // SAFETY: chdir(2) with a static C string.
    if unsafe { libc::chdir(c"/".as_ptr()) } != 0 {
        anyhow::bail!("chdir(/) failed: {}", std::io::Error::last_os_error());
    }

    // procfs: a cold fragment mounts it, so a warm one must too. Without it
    // `ps`, `top` and even `ttyname(3)` fail, and `/proc/self` is missing.
    // Mounted once in the mother's private mount namespace; every child
    // inherits it. The mount namespace is owned by the new user namespace, so
    // CAP_SYS_ADMIN is still held here (caps are dropped below).
    if Path::new("/proc").is_dir() {
        // SAFETY: mount(2) with static C strings and no data.
        let rc = unsafe {
            libc::mount(
                c"proc".as_ptr(),
                c"/proc".as_ptr(),
                c"proc".as_ptr(),
                libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
                std::ptr::null(),
            )
        };
        if rc != 0 {
            anyhow::bail!(
                "warm mother: mount(/proc) failed: {}",
                std::io::Error::last_os_error()
            );
        }
    }

    // tmpfs hygiene inside the new root. `/run` and `/var/tmp` are included
    // because a session's upper layer is on disk: without them a service's
    // pidfile would be persisted forever.
    for (dir, path) in [
        (c"/tmp", "/tmp"),
        (c"/run", "/run"),
        (c"/var/tmp", "/var/tmp"),
        (c"/dev/shm", "/dev/shm"),
    ] {
        if !Path::new(path).is_dir() {
            continue;
        }
        // SAFETY: mount(2) with C strings and a static option string.
        let rc = unsafe {
            libc::mount(
                c"tmpfs".as_ptr(),
                dir.as_ptr(),
                c"tmpfs".as_ptr(),
                0,
                c"mode=1777".as_ptr().cast(),
            )
        };
        if rc != 0 {
            anyhow::bail!(
                "warm mother: mount({}) failed: {}",
                path,
                std::io::Error::last_os_error()
            );
        }
    }

    // === Security stack ===
    // Order: landlock -> caps/no_new_privs -> seccomp -> serve.
    // Landlock and the capability drop need no privileges; the seccomp filter
    // goes last so it cannot block the remaining setup syscalls.
    apply_child_landlock(setup.policy.file_write).map_err(anyhow::Error::msg)?;
    drop_child_capabilities(setup.last_cap).map_err(anyhow::Error::msg)?;

    seccomp_rs::apply_profile(setup.policy.seccomp).with_context(|| {
        format!(
            "seccomp profile '{}' could not be installed",
            setup.policy.seccomp
        )
    })?;

    Ok(())
}

/// Maximum number of pipelined `Exec` frames queued in the warm mother while
/// a child process is executing.
const MAX_PENDING_EXECS: usize = 64;

/// Serve exec requests from the daemon forever.
///
/// The mother is already chrooted, namespaced, Landlocked, capability-dropped
/// and seccomp-filtered. Per request it reads a frame (or pops a pipelined
/// frame buffered while waiting on the previous child), forks, waits, and
/// writes the exit status back (echoing any optional `req_id` tag).
///
/// Because the mother is single-threaded and shares its PID namespace, child
/// execution itself remains strictly sequential (FIFO); however, incoming
/// `Exec` frames arriving while a child runs are queued instead of dropped so
/// the daemon never holds a mutex across blocking child waits.
fn mother_loop(mother_fd: RawFd) -> ! {
    // SAFETY: the fd was moved to MOTHER_SOCKET_FD in the child and is owned
    // by this stream for the rest of the process lifetime.
    let mut stream = unsafe { UnixStream::from_raw_fd(mother_fd) };
    let mut pending_execs: VecDeque<(Message, Vec<RawFd>)> = VecDeque::new();
    let mut pending_signals: HashMap<u64, u8> = HashMap::new();

    loop {
        let (msg, fds) = if let Some(queued) = pending_execs.pop_front() {
            queued
        } else {
            let mut fds: Vec<RawFd> = Vec::new();
            let msg = match read_message_with_fds(&stream, &mut fds) {
                Ok(msg) => msg,
                Err(_) => unsafe { libc::_exit(127) },
            };
            (msg, fds)
        };

        if msg.msg_type == MessageType::Signal {
            // A relayed interrupt that arrived after its request already
            // finished. If it carries a target req_id, remember it only if a
            // queued request matches; otherwise drop it cleanly.
            if msg.payload.len() >= 9 {
                let signo = msg.payload[0];
                let target_id = u64::from_le_bytes([
                    msg.payload[1],
                    msg.payload[2],
                    msg.payload[3],
                    msg.payload[4],
                    msg.payload[5],
                    msg.payload[6],
                    msg.payload[7],
                    msg.payload[8],
                ]);
                if pending_signals.len() >= MAX_PENDING_EXECS
                    && !pending_signals.contains_key(&target_id)
                {
                    if let Some(&oldest_id) = pending_signals.keys().min() {
                        pending_signals.remove(&oldest_id);
                    }
                }
                pending_signals.insert(target_id, signo);
            }
            close_fds(&fds);
            continue;
        }

        if msg.msg_type != MessageType::Exec {
            let response = ExecResponse {
                exit_code: 127,
                pid: 0,
                error: Some(format!(
                    "mother only accepts Exec requests, got {:?}",
                    msg.msg_type
                )),
            };
            if write_exec_response_with_id(&mut stream, &response, None).is_err() {
                unsafe { libc::_exit(127) };
            }
            close_fds(&fds);
            continue;
        }

        let (request, req_id) = match parse_exec_request_with_id(&msg.payload) {
            Ok(parsed) => parsed,
            Err(e) => {
                let parsed_req_id = if msg.payload.len() >= 8 {
                    let tail = &msg.payload[msg.payload.len() - 8..];
                    Some(u64::from_le_bytes([
                        tail[0], tail[1], tail[2], tail[3], tail[4], tail[5], tail[6], tail[7],
                    ]))
                } else {
                    None
                };
                let response = ExecResponse {
                    exit_code: 127,
                    pid: 0,
                    error: Some(e.to_string()),
                };
                if write_exec_response_with_id(&mut stream, &response, parsed_req_id).is_err() {
                    unsafe { libc::_exit(127) };
                }
                close_fds(&fds);
                continue;
            }
        };

        // SAFETY: fork(2) from the single-threaded mother. The child only
        // touches async-signal-safe libc entry points and execs.
        match unsafe { fork() } {
            Ok(ForkResult::Child) => mother_exec_child(&request, &fds),
            Ok(ForkResult::Parent { child }) => {
                // The child inherited its own copies; the mother must not keep
                // them or the client's terminal stays open for the pool's life.
                close_fds(&fds);
                if let Some(id) = req_id {
                    if let Some(signo) = pending_signals.remove(&id) {
                        let signal = Signal::try_from(signo as i32).unwrap_or(Signal::SIGTERM);
                        let _ = kill(child, signal);
                    }
                }
                if request.session.is_some() {
                    let pidfd =
                        unsafe { libc::syscall(libc::SYS_pidfd_open, child.as_raw(), 0) as RawFd };
                    let started = ExecResponse {
                        exit_code: 0,
                        pid: child.as_raw() as u32,
                        error: None,
                    };
                    let started_payload = encode_exec_response_with_id(&started, req_id);
                    let started_msg = Message::new(MessageType::ExecResponse, started_payload);
                    let fds_to_send = if pidfd >= 0 { vec![pidfd] } else { vec![] };
                    let write_res = write_message_with_fds(&stream, &started_msg, &fds_to_send);
                    if pidfd >= 0 {
                        unsafe { libc::close(pidfd) };
                    }
                    if write_res.is_err() {
                        unsafe { libc::_exit(127) };
                    }
                }
                let exit_code = wait_for_child_interruptible(
                    child,
                    &stream,
                    req_id,
                    &mut pending_execs,
                    &mut pending_signals,
                );
                let response = ExecResponse {
                    exit_code,
                    pid: child.as_raw() as u32,
                    error: None,
                };
                let w_res = write_exec_response_with_id(&mut stream, &response, req_id);
                if w_res.is_err() {
                    unsafe { libc::_exit(127) };
                }
            }
            Err(e) => {
                close_fds(&fds);
                if let Some(id) = req_id {
                    pending_signals.remove(&id);
                }
                let response = ExecResponse {
                    exit_code: 127,
                    pid: 0,
                    error: Some(format!("mother fork failed: {}", e)),
                };
                if write_exec_response_with_id(&mut stream, &response, req_id).is_err() {
                    unsafe { libc::_exit(127) };
                }
            }
        }
    }
}

/// Forked child of the mother: redirect stdio, apply the request environment,
/// and exec the command. Never returns.
///
/// `stdio` holds the descriptors the client sent with the request (stdin,
/// stdout, stderr). Missing entries fall back to the mother's `/dev/null`, which
/// is the pre-handoff behaviour: a warm run without a terminal still reports an
/// exit code, it just has nowhere to print.
fn mother_exec_child(request: &ExecRequest, stdio: &[RawFd]) -> ! {
    // The mother is the parent: if it is killed (daemon cleanup, crash), the
    // command must not survive as an orphan.
    // SAFETY: prctl with PR_SET_PDEATHSIG takes a signal number as arg2.
    unsafe {
        libc::prctl(PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0);
        for fd in 0..3i32 {
            let source = stdio.get(fd as usize).copied().unwrap_or(MOTHER_DEVNULL_FD);
            libc::dup2(source, fd);
        }
        // A pty from the client must become the command's controlling
        // terminal, otherwise the command can open it but cannot read it: it is
        // in the mother's session, so reads return EIO and job control is off.
        // setsid makes it a session leader; TIOCSCTTY then claims the slave.
        if libc::isatty(libc::STDIN_FILENO) == 1 {
            libc::setsid();
            libc::ioctl(libc::STDIN_FILENO, libc::TIOCSCTTY, 0);
        }

        // The profile name is a daemon-only carrier; it must not leak into the
        // command's environment even if the daemon itself was started with it.
        libc::unsetenv(c"PHANTOM_PROFILE".as_ptr());
    }

    if let Some(ref cwd) = request.cwd {
        let Ok(c_cwd) = CString::new(cwd.as_str()) else {
            unsafe { libc::_exit(127) };
        };
        // SAFETY: chdir(2) with a valid C string.
        if unsafe { libc::chdir(c_cwd.as_ptr()) } != 0 {
            unsafe { libc::_exit(127) };
        }
    }

    for (key, val) in &request.env {
        let (Ok(c_key), Ok(c_val)) = (CString::new(key.as_str()), CString::new(val.as_str()))
        else {
            unsafe { libc::_exit(127) };
        };
        // SAFETY: setenv(3) with valid NUL-terminated strings; overwrite = 1.
        unsafe {
            libc::setenv(c_key.as_ptr(), c_val.as_ptr(), 1);
        }
    }

    let c_cmd = match CString::new(request.command.as_str()) {
        Ok(cmd) => cmd,
        Err(_) => unsafe { libc::_exit(127) },
    };

    let mut c_args: Vec<CString> = Vec::with_capacity(request.args.len() + 1);
    c_args.push(c_cmd.clone());
    for arg in &request.args {
        match CString::new(arg.as_str()) {
            Ok(c_arg) => c_args.push(c_arg),
            Err(_) => unsafe { libc::_exit(127) },
        }
    }

    // SAFETY: execvp(3) with a valid argv; it only returns on failure.
    let _ = execvp(&c_cmd, &c_args);
    unsafe { libc::_exit(127) }
}

/// Wait for the child while staying responsive to a `Signal` frame.
///
/// The mother is the only process that can signal the command: the command lives
/// in the mother's PID namespace, so a host-side pid is meaningless to it. The
/// daemon relays the caller's Ctrl+C as a frame, and this loop turns it into a
/// real signal. Without this the client's terminal interrupt would kill the CLI
/// and leave the command running.
fn wait_for_child_interruptible(
    child: Pid,
    stream: &UnixStream,
    active_req_id: Option<u64>,
    pending_execs: &mut VecDeque<(Message, Vec<RawFd>)>,
    pending_signals: &mut HashMap<u64, u8>,
) -> i32 {
    // A 50 ms poll cadence made every warm run wait up to a full tick for its
    // exit status — the dominant cost of a short command. A pidfd becomes
    // readable exactly when the child exits, so poll can block until either the
    // child is gone or the client sends a signal frame. Kernels before 5.3 have
    // no pidfd_open; there the old cadence remains as a fallback.
    // SAFETY: pidfd_open(2) takes (pid, flags); flags are 0.
    let pidfd = unsafe { libc::syscall(libc::SYS_pidfd_open, child.as_raw(), 0) } as RawFd;
    let code = wait_for_child_with_pidfd(
        child,
        stream,
        pidfd,
        active_req_id,
        pending_execs,
        pending_signals,
    );
    if pidfd >= 0 {
        let _ = nix::unistd::close(pidfd);
    }
    code
}

fn wait_for_child_with_pidfd(
    child: Pid,
    stream: &UnixStream,
    pidfd: RawFd,
    active_req_id: Option<u64>,
    pending_execs: &mut VecDeque<(Message, Vec<RawFd>)>,
    pending_signals: &mut HashMap<u64, u8>,
) -> i32 {
    let fd = stream.as_raw_fd();
    loop {
        match nix::sys::wait::waitpid(child, Some(nix::sys::wait::WaitPidFlag::WNOHANG)) {
            Ok(nix::sys::wait::WaitStatus::Exited(_, code)) => {
                return code;
            }
            Ok(nix::sys::wait::WaitStatus::Signaled(_, sig, _)) => {
                return 128 + sig as i32;
            }
            Ok(_) => {}
            Err(nix::errno::Errno::EINTR) => continue,
            Err(_) => return 127,
        }

        let mut pfds = [
            libc::pollfd {
                fd: pidfd,
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        // With a pidfd the wait is exact: block until the child exits or a
        // frame arrives. Without one, fall back to the reap cadence.
        let timeout = if pidfd >= 0 { -1 } else { 50 };
        // SAFETY: two initialised pollfds.
        let ready = unsafe { libc::poll(pfds.as_mut_ptr(), 2, timeout) };
        if ready < 0 {
            if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return 127;
        }
        if ready == 0 {
            continue;
        }
        if (pfds[1].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) == 0 {
            // Child exited (pidfd readable; the next waitpid reaps it).
            continue;
        }
        if (pfds[1].revents & libc::POLLIN) == 0 {
            // Socket hung up or errored with no readable frame left.
            return 127;
        }

        let mut fds = Vec::new();
        match read_message_with_fds(stream, &mut fds) {
            Ok(msg) if msg.msg_type == MessageType::Signal => {
                let signo = msg.payload.first().copied().unwrap_or(libc::SIGTERM as u8);
                let target_id = if msg.payload.len() >= 9 {
                    Some(u64::from_le_bytes([
                        msg.payload[1],
                        msg.payload[2],
                        msg.payload[3],
                        msg.payload[4],
                        msg.payload[5],
                        msg.payload[6],
                        msg.payload[7],
                        msg.payload[8],
                    ]))
                } else {
                    None
                };
                if target_id.is_none() || target_id == active_req_id {
                    let signal = Signal::try_from(signo as i32).unwrap_or(Signal::SIGTERM);
                    let _ = kill(child, signal);
                } else if let Some(id) = target_id {
                    pending_signals.insert(id, signo);
                }
                close_fds(&fds);
            }
            // Buffer pipelined Exec frames (and their stdio fds) for FIFO
            // execution once the current child exits.
            Ok(msg) if msg.msg_type == MessageType::Exec => {
                if pending_execs.len() >= MAX_PENDING_EXECS {
                    close_fds(&fds);
                    let req_id = parse_exec_request_with_id(&msg.payload)
                        .ok()
                        .and_then(|(_, id)| id);
                    let response = ExecResponse {
                        exit_code: 127,
                        pid: 0,
                        error: Some("warm mother pending exec queue full".to_string()),
                    };
                    let mut writer = stream;
                    if write_exec_response_with_id(&mut writer, &response, req_id).is_err() {
                        return 127;
                    }
                } else {
                    pending_execs.push_back((msg, fds));
                }
            }
            Ok(_) => {
                close_fds(&fds);
            }
            Err(_) => {
                close_fds(&fds);
                return 127;
            }
        }
    }
}

/// Waiter registration for a pipelined non-session `Exec` request.
struct MotherWaiter {
    tx: std::sync::mpsc::SyncSender<Result<Message>>,
    wake_fd: Arc<OwnedFd>,
}

impl MotherWaiter {
    fn notify(self, result: Result<Message>) {
        let _ = self.tx.send(result);
        let one: u64 = 1;
        // Non-blocking EAGAIN means a wakeup is already pending, which is fine.
        let _ = nix::unistd::write(&self.wake_fd, &one.to_ne_bytes());
    }
}

/// Pending response channels for pipelined non-session `Exec` requests sent to
/// the shared warm mother, keyed by `req_id`.
type MotherPendingMap = HashMap<u64, MotherWaiter>;

/// Dedicated reader/demultiplexer loop for the shared warm mother socket.
///
/// Continuously reads `ExecResponse` frames outside any write mutex and routes
/// each response to the waiter registered under its trailing `req_id`. If the
/// mother connection fails or closes, every pending waiter is immediately woken
/// with an error so no caller can deadlock.
fn mother_reader_loop(reader_stream: UnixStream, pending: Arc<Mutex<MotherPendingMap>>) {
    let err_msg = loop {
        let mut fds = Vec::new();
        let msg = match read_message_with_fds(&reader_stream, &mut fds) {
            Ok(msg) => {
                close_fds(&fds);
                msg
            }
            Err(e) => {
                close_fds(&fds);
                break format!("warm mother connection closed: {}", e);
            }
        };

        let req_id = parse_exec_response_with_id(&msg.payload)
            .ok()
            .and_then(|(_, id)| id);

        let waiter = {
            let mut map = pending.lock().unwrap();
            if let Some(id) = req_id {
                map.remove(&id)
            } else if map.len() == 1 {
                let only_key = *map.keys().next().unwrap();
                map.remove(&only_key)
            } else if map.len() > 1 {
                break "warm mother sent untagged response with multiple requests in flight"
                    .to_string();
            } else {
                None
            }
        };

        if let Some(waiter) = waiter {
            waiter.notify(Ok(msg));
        }
    };

    let waiters: Vec<_> = {
        let mut map = pending.lock().unwrap();
        map.drain().map(|(_, w)| w).collect()
    };
    for waiter in waiters {
        waiter.notify(Err(anyhow::anyhow!("{}", err_msg)));
    }
}

/// Send a `req_id`-tagged `Signal` frame to the warm mother, briefly locking
/// only the writer stream.
fn send_mother_signal(
    mother_writer: &Arc<Mutex<Option<UnixStream>>>,
    req_id: u64,
    signo: u8,
) -> Result<()> {
    let mut payload = Vec::with_capacity(9);
    payload.push(signo);
    payload.extend_from_slice(&req_id.to_le_bytes());
    let msg = Message::new(MessageType::Signal, payload);

    let guard = mother_writer.lock().unwrap();
    let stream = guard.as_ref().context("warm mother is not running")?;
    write_message_with_fds(stream, &msg, &[]).context("Failed to relay signal to warm mother")
}

/// Wait for a pipelined mother response on `rx` while relaying client
/// interrupts tagged with `req_id`.
///
/// Uses an `eventfd` so the caller wakes immediately when `mother_reader_loop`
/// delivers the response, with zero polling latency. Neither `mother_writer`
/// nor `mother_pending` is held across the wait.
fn await_mother_response_pipelined(
    req_id: u64,
    rx: std::sync::mpsc::Receiver<Result<Message>>,
    wake_fd: &OwnedFd,
    mother_writer: &Arc<Mutex<Option<UnixStream>>>,
    mother_pending: &Arc<Mutex<MotherPendingMap>>,
    client: &UnixStream,
) -> Result<Message> {
    let wake_raw = wake_fd.as_raw_fd();
    let client_fd = client.as_raw_fd();
    let mut client_open = true;

    loop {
        match rx.try_recv() {
            Ok(res) => return res,
            Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                mother_pending.lock().unwrap().remove(&req_id);
                anyhow::bail!("warm mother reader disconnected before response arrived");
            }
            Err(std::sync::mpsc::TryRecvError::Empty) => {}
        }

        let mut pfds = [
            libc::pollfd {
                fd: wake_raw,
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: if client_open { client_fd } else { -1 },
                events: libc::POLLIN,
                revents: 0,
            },
        ];

        // SAFETY: two valid pollfds; blocks until response eventfd or client signal/EOF.
        let ready = unsafe { libc::poll(pfds.as_mut_ptr(), 2, -1) };
        if ready < 0 {
            if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(std::io::Error::last_os_error()).context("poll failed");
        }

        if pfds[0].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 {
            let mut val = [0u8; std::mem::size_of::<u64>()];
            let _ = nix::unistd::read(
                unsafe { std::os::fd::BorrowedFd::borrow_raw(wake_raw) },
                &mut val,
            );
            match rx.try_recv() {
                Ok(res) => return res,
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    mother_pending.lock().unwrap().remove(&req_id);
                    anyhow::bail!("warm mother reader disconnected before response arrived");
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => continue,
            }
        }

        if pfds[1].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 {
            let mut byte = [0u8; 1];
            let (signo, eof) = match nix::unistd::read(
                unsafe { std::os::fd::BorrowedFd::borrow_raw(client_fd) },
                &mut byte,
            ) {
                Ok(n) if n > 0 => (byte[0], false),
                _ => (libc::SIGKILL as u8, true),
            };
            if eof {
                client_open = false;
            }
            send_mother_signal(mother_writer, req_id, signo)?;
        }
    }
}

/// Shared state for the warm fragment daemon
pub struct DaemonState {
    pub config: DaemonConfig,
    pub running: Arc<AtomicBool>,
    pub children: Arc<Mutex<HashMap<u32, ChildProcess>>>,
    pub daemon_id: u64,
    pub start_time: Instant,
    pub total_requests: Arc<AtomicU64>,
    pub failed_requests: Arc<AtomicU64>,
    pub total_response_time_ms: Arc<AtomicU64>,
    pub cgroup_active: Arc<AtomicBool>,
    pub mother_pid: AtomicI32,
    pub mother_fd: Arc<Mutex<Option<UnixStream>>>,
    mother_writer: Arc<Mutex<Option<UnixStream>>>,
    mother_next_req_id: AtomicU64,
    mother_pending: Arc<Mutex<MotherPendingMap>>,
    pub mother_cgroup: Option<CgroupManager>,
    pub active_sessions: Arc<Mutex<HashMap<String, ActiveSession>>>,
}

impl DaemonState {
    #[allow(dead_code)]
    pub fn get_health_status(&self) -> HealthStatus {
        let uptime = self.start_time.elapsed().as_secs();
        let total = self.total_requests.load(Ordering::Relaxed);
        let failed = self.failed_requests.load(Ordering::Relaxed);
        let total_time = self.total_response_time_ms.load(Ordering::Relaxed);

        let avg_response_time = if total > 0 {
            total_time as f64 / total as f64
        } else {
            0.0
        };

        HealthStatus {
            uptime_secs: uptime,
            total_requests: total,
            failed_requests: failed,
            avg_response_time_ms: avg_response_time,
            active_children: self.children.lock().unwrap().len(),
            cgroup_active: self.cgroup_active.load(Ordering::Relaxed),
            daemon_pid: std::process::id(),
        }
    }

    pub fn record_request(&self, latency_ms: u64, success: bool) {
        self.total_requests.fetch_add(1, Ordering::Relaxed);
        self.total_response_time_ms
            .fetch_add(latency_ms, Ordering::Relaxed);
        if !success {
            self.failed_requests.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[allow(dead_code)]
    pub fn prune_dead_children(&self) -> usize {
        let mut locked_children = self.children.lock().unwrap();
        let pids: Vec<u32> = locked_children.keys().copied().collect();
        let mut to_remove = Vec::new();

        for pid in pids {
            match nix::sys::wait::waitpid(
                nix::unistd::Pid::from_raw(pid as i32),
                Some(nix::sys::wait::WaitPidFlag::WNOHANG),
            ) {
                Ok(nix::sys::wait::WaitStatus::StillAlive) => {}
                Ok(_) => to_remove.push(pid),
                Err(nix::errno::Errno::ECHILD) => to_remove.push(pid),
                Err(_) => {}
            }
        }

        let mut pruned = 0;
        for pid in to_remove {
            if let Some(child) = locked_children.remove(&pid) {
                if let Some(cgroup) = child.cgroup {
                    if let Err(e) = cgroup.destroy() {
                        log::warn!("Failed to destroy cgroup for PID {}: {:?}", pid, e);
                    }
                    log::debug!("Removed dead child PID {} with cgroup", pid);
                } else {
                    log::debug!("Removed dead child PID {}", pid);
                }
                pruned += 1;
            }
        }

        pruned
    }

    #[allow(dead_code)]
    pub fn export_prometheus_metrics(&self) -> String {
        let health = self.get_health_status();
        let successful = health.total_requests.saturating_sub(health.failed_requests);

        format!(
            "# HELP phantom_warm_uptime_seconds Daemon uptime in seconds\n             # TYPE phantom_warm_uptime_seconds counter\n             phantom_warm_uptime_seconds {}\n             # HELP phantom_warm_requests_total Total requests handled\n             # TYPE phantom_warm_requests_total counter\n             phantom_warm_requests_total {}\n             # HELP phantom_warm_requests_failed Total failed requests\n             # TYPE phantom_warm_requests_failed counter\n             phantom_warm_requests_failed {}\n             # HELP phantom_warm_requests_successful Total successful requests\n             # TYPE phantom_warm_requests_successful counter\n             phantom_warm_requests_successful {}\n             # HELP phantom_warm_response_time_ms Average response time in milliseconds\n             # TYPE phantom_warm_response_time_ms gauge\n             phantom_warm_response_time_ms {}\n             # HELP phantom_warm_active_children Current active child processes\n             # TYPE phantom_warm_active_children gauge\n             phantom_warm_active_children {}\n             # HELP phantom_warm_cgroup_active Cgroup status (1=active, 0=inactive)\n             # TYPE phantom_warm_cgroup_active gauge\n             phantom_warm_cgroup_active {}\n             # HELP phantom_warm_daemon_pid Daemon process ID\n             # TYPE phantom_warm_daemon_pid gauge\n             phantom_warm_daemon_pid {}\n",
            health.uptime_secs,
            health.total_requests,
            health.failed_requests,
            successful,
            health.avg_response_time_ms,
            health.active_children,
            if health.cgroup_active { 1 } else { 0 },
            health.daemon_pid,
        )
    }

    pub fn check_idle_freeze(&self) {
        let mut sessions = self.active_sessions.lock().unwrap();
        for session in sessions.values_mut() {
            if !session.is_attached && !session.is_frozen {
                if let (Some(secs), Some(last_detached)) =
                    (session.freeze_after, session.last_detached)
                {
                    if last_detached.elapsed() >= Duration::from_secs(secs) {
                        if let Some(ref cgroup) = session.mother_cgroup {
                            match cgroup.freeze() {
                                Ok(()) => {
                                    if !cgroup.is_frozen().unwrap_or(false) {
                                        log::warn!(
                                            "cgroup freeze rejected for idle session '{}'",
                                            session.name
                                        );
                                    } else {
                                        log::info!(
                                            "Session '{}' idle frozen after {}s",
                                            session.name,
                                            secs
                                        );
                                        session.is_frozen = true;
                                        let _ = SessionStore::update_state(
                                            &session.name,
                                            SessionState::Frozen,
                                        );
                                    }
                                }
                                Err(e) => {
                                    log::warn!(
                                        "Failed to freeze cgroup for idle session '{}': {:?}",
                                        session.name,
                                        e
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

/// Socket-based warm fragment daemon
pub struct WarmDaemon {
    pub state: Arc<DaemonState>,
    listener: UnixListener,
    metrics_port: u16,
    mother_reader_handle: Option<std::thread::JoinHandle<()>>,
    metrics_server_handle: Option<std::thread::JoinHandle<()>>,
}

fn spawn_mother_process(
    config: &DaemonConfig,
    cgroup_name: &str,
    listener_fd: Option<RawFd>,
    layer: Option<(PathBuf, LayerKind)>,
) -> Result<(Pid, UnixStream, Option<CgroupManager>)> {
    let (mother_setup, mother_cgroup) = MotherSetup::prepare(config, cgroup_name, layer)?;

    let (daemon_sock, mother_sock) =
        UnixStream::pair().context("Failed to create daemon↔mother socketpair")?;
    let daemon_fd = daemon_sock.into_raw_fd();
    let mother_fd = mother_sock.into_raw_fd();

    let mother_pid = match unsafe { fork() } {
        Ok(ForkResult::Child) => {
            unsafe {
                libc::close(daemon_fd);
                if let Some(lfd) = listener_fd {
                    if lfd != MOTHER_SOCKET_FD && lfd != mother_fd {
                        libc::close(lfd);
                    }
                }
            }
            if mother_fd != MOTHER_SOCKET_FD {
                unsafe {
                    if libc::dup2(mother_fd, MOTHER_SOCKET_FD) < 0 {
                        libc::_exit(127);
                    }
                    libc::close(mother_fd);
                }
            }
            close_inherited_fds(MOTHER_SOCKET_FD);
            unsafe {
                libc::fcntl(MOTHER_SOCKET_FD, libc::F_SETFD, libc::FD_CLOEXEC);
                // Do not set PR_SET_PDEATHSIG here: in multithreaded daemon,
                // PDEATHSIG fires when the creating thread terminates, killing
                // the mother prematurely. Socket EOF handles daemon death cleanly.
                if libc::getppid() == 1 {
                    libc::_exit(127);
                }
            }
            sandbox_mother(config, &mother_setup)
        }
        Ok(ForkResult::Parent { child }) => {
            let _ = nix::unistd::close(mother_fd);
            child
        }
        Err(e) => {
            let _ = nix::unistd::close(daemon_fd);
            let _ = nix::unistd::close(mother_fd);
            if let Some(cgroup) = mother_cgroup {
                let _ = cgroup.destroy();
            }
            return Err(anyhow::anyhow!("Failed to fork warm mother: {:?}", e));
        }
    };

    let mother_stream = unsafe { UnixStream::from_raw_fd(daemon_fd) };
    Ok((mother_pid, mother_stream, mother_cgroup))
}

impl WarmDaemon {
    pub fn new(config: DaemonConfig) -> Result<Self> {
        if let Some(parent) = config.socket_path.parent() {
            fs::create_dir_all(parent)
                .with_context(|| format!("Failed to create socket directory: {:?}", parent))?;
        }

        if config.socket_path.exists() {
            if UnixStream::connect(&config.socket_path).is_ok() {
                anyhow::bail!(
                    "A warm daemon is already listening on {:?}; refusing to replace its socket",
                    config.socket_path
                );
            }
            fs::remove_file(&config.socket_path).with_context(|| {
                format!("Failed to remove stale socket: {:?}", config.socket_path)
            })?;
        }

        // Reconcile before binding: SessionStore::list() pings each session's
        // socket, which would deadlock against our own bound-but-unaccepted listener.
        let store = SessionStore::new();
        if let Ok(sessions) = store.list() {
            for s in sessions {
                if s.socket == config.socket_path {
                    let _ = SessionStore::delete_session(&s.name);
                    // The session's layer is unreachable now: nothing can attach
                    // to a session this daemon just dropped.
                    crate::layer::remove(&crate::layer::session_layer_dir(
                        &config.layers_path,
                        &s.name,
                    ));
                }
            }
        }

        let listener = UnixListener::bind(&config.socket_path)
            .with_context(|| format!("Failed to bind to socket: {:?}", config.socket_path))?;

        #[cfg(unix)]
        {
            let mut perms = fs::metadata(&config.socket_path)?.permissions();
            perms.set_mode(0o600);
            fs::set_permissions(&config.socket_path, perms)?;
        }

        listener
            .set_nonblocking(true)
            .context("Failed to set socket non-blocking")?;

        let daemon_id = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);

        let default_cgroup = format!("phantom_warm_mother_{}", daemon_id);
        let listener_fd = listener.as_raw_fd();
        // The pool shares one mother, so it shares one upper layer. The image
        // stays read-only to every command in the pool; commands do not get
        // private storage from each other (sessions do).
        let (mother_pid, mother_stream, mother_cgroup) = spawn_mother_process(
            &config,
            &default_cgroup,
            Some(listener_fd),
            Some((
                crate::layer::pool_layer_dir(&config.layers_path, &config.image),
                LayerKind::Tmpfs {
                    size_mb: crate::layer::DEFAULT_UPPER_SIZE_MB,
                },
            )),
        )?;
        let metrics_port = config.metrics_port;

        let mother_writer_stream = mother_stream
            .try_clone()
            .context("Failed to clone warm mother stream for writer")?;
        let mother_reader_stream = mother_stream
            .try_clone()
            .context("Failed to clone warm mother stream for reader")?;
        let mother_pending: Arc<Mutex<MotherPendingMap>> = Arc::new(Mutex::new(HashMap::new()));
        let mother_pending_reader = Arc::clone(&mother_pending);
        let mother_reader_handle = std::thread::spawn(move || {
            mother_reader_loop(mother_reader_stream, mother_pending_reader);
        });

        let state = Arc::new(DaemonState {
            config,
            running: Arc::new(AtomicBool::new(true)),
            children: Arc::new(Mutex::new(HashMap::new())),
            daemon_id,
            start_time: Instant::now(),
            total_requests: Arc::new(AtomicU64::new(0)),
            failed_requests: Arc::new(AtomicU64::new(0)),
            total_response_time_ms: Arc::new(AtomicU64::new(0)),
            cgroup_active: Arc::new(AtomicBool::new(false)),
            mother_pid: AtomicI32::new(mother_pid.as_raw()),
            mother_fd: Arc::new(Mutex::new(Some(mother_stream))),
            mother_writer: Arc::new(Mutex::new(Some(mother_writer_stream))),
            mother_next_req_id: AtomicU64::new(1),
            mother_pending,
            mother_cgroup,
            active_sessions: Arc::new(Mutex::new(HashMap::new())),
        });

        let mut daemon = Self {
            state,
            listener,
            metrics_port,
            mother_reader_handle: Some(mother_reader_handle),
            metrics_server_handle: None,
        };

        daemon.start_metrics_server()?;
        Ok(daemon)
    }

    pub fn socket_path(&self) -> &Path {
        &self.state.config.socket_path
    }

    pub fn pid(&self) -> u32 {
        std::process::id()
    }

    #[allow(dead_code)]
    pub fn mother_pid(&self) -> u32 {
        self.state.mother_pid.load(Ordering::Relaxed) as u32
    }

    #[allow(dead_code)]
    pub fn get_health_status(&self) -> HealthStatus {
        self.state.get_health_status()
    }

    #[allow(dead_code)]
    pub fn export_prometheus_metrics(&self) -> String {
        self.state.export_prometheus_metrics()
    }

    #[allow(dead_code)]
    pub fn prune_dead_children(&self) -> usize {
        self.state.prune_dead_children()
    }

    pub fn set_cgroup_active(&self, active: bool) {
        self.state.cgroup_active.store(active, Ordering::Relaxed);
    }

    fn apply_daemon_cgroup(&self, profile: &HardwareProfile) -> Result<()> {
        let cgroup_name = format!("phantom_daemon_{}", self.state.daemon_id);
        let cgroup = CgroupManager::new(&cgroup_name);
        cgroup.create()?;

        if profile.memory_mb > 0 {
            cgroup.set_memory_limit(profile.memory_mb as u64)?;
        }
        if profile.cpu_count > 0 {
            cgroup.set_cpu_limit(profile.cpu_count as u64)?;
        }

        cgroup.add_process(self.pid() as i32)?;
        self.set_cgroup_active(true);
        Ok(())
    }

    fn start_metrics_server(&mut self) -> Result<()> {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let metrics_port = self.metrics_port;
        let state = Arc::clone(&self.state);

        let handle = std::thread::spawn(move || {
            let addr = format!("0.0.0.0:{}", metrics_port);
            let listener = match TcpListener::bind(&addr) {
                Ok(l) => {
                    log::info!("Metrics server listening on http://{}", addr);
                    l
                }
                Err(e) => {
                    log::warn!("Failed to start metrics server on {}: {}", addr, e);
                    return;
                }
            };

            listener.set_nonblocking(true).ok();

            for stream in listener.incoming() {
                if !state.running.load(Ordering::Relaxed) {
                    break;
                }

                let mut stream = match stream {
                    Ok(s) => s,
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(std::time::Duration::from_millis(10));
                        continue;
                    }
                    Err(_) => continue,
                };

                stream
                    .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                    .ok();

                let mut buffer = [0u8; 1024];
                if stream.read(&mut buffer).is_err() {
                    continue;
                }

                let request = String::from_utf8_lossy(&buffer);
                if request.starts_with("GET /metrics") {
                    let health = state.get_health_status();
                    let mut metrics = String::new();
                    metrics.push_str(
                        "# HELP phantom_daemon_uptime_seconds Daemon uptime in seconds\n",
                    );
                    metrics.push_str("# TYPE phantom_daemon_uptime_seconds gauge\n");
                    metrics.push_str(&format!(
                        "phantom_daemon_uptime_seconds {}\n",
                        health.uptime_secs
                    ));

                    metrics.push_str("# HELP phantom_requests_total Total requests handled\n");
                    metrics.push_str("# TYPE phantom_requests_total counter\n");
                    metrics.push_str(&format!(
                        "phantom_requests_total {}\n",
                        health.total_requests
                    ));

                    metrics.push_str("# HELP phantom_requests_failed Total failed requests\n");
                    metrics.push_str("# TYPE phantom_requests_failed counter\n");
                    metrics.push_str(&format!(
                        "phantom_requests_failed {}\n",
                        health.failed_requests
                    ));

                    metrics.push_str("# HELP phantom_avg_response_time_ms Average response time in milliseconds\n");
                    metrics.push_str("# TYPE phantom_avg_response_time_ms gauge\n");
                    metrics.push_str(&format!(
                        "phantom_avg_response_time_ms {:.3}\n",
                        health.avg_response_time_ms
                    ));

                    metrics.push_str("# HELP phantom_cgroup_active Whether cgroups are active\n");
                    metrics.push_str("# TYPE phantom_cgroup_active gauge\n");
                    metrics.push_str(&format!(
                        "phantom_cgroup_active {}\n",
                        if health.cgroup_active { 1 } else { 0 }
                    ));

                    use metrics_rs::MetricsCollector;
                    let collector = MetricsCollector::new();
                    if let Ok(collected) = collector.export() {
                        metrics.push_str(&collected);
                    }

                    let response = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain; version=0.0.4\r\nContent-Length: {}\r\n\r\n{}",
                        metrics.len(),
                        metrics
                    );
                    let _ = stream.write_all(response.as_bytes());
                } else if request.starts_with("GET /health") {
                    let response = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nOK";
                    let _ = stream.write_all(response.as_bytes());
                } else {
                    let response = "HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\n\r\nNot Found";
                    let _ = stream.write_all(response.as_bytes());
                }
                let _ = stream.flush();
            }
        });

        self.metrics_server_handle = Some(handle);
        Ok(())
    }

    pub fn run(&mut self) -> Result<()> {
        log::info!(
            "Warm daemon started (PID: {}, socket: {:?})",
            self.pid(),
            self.socket_path()
        );
        detach_daemon_session();

        if let Some(ref profile) = self.state.config.hardware_profile {
            if let Err(e) = self.apply_daemon_cgroup(profile) {
                log::warn!("Failed to apply daemon cgroup: {:?}", e);
            }
        }

        let running = Arc::clone(&self.state.running);
        ctrlc_handler(move || {
            log::info!("Received shutdown signal");
            running.store(false, Ordering::SeqCst);
        })?;

        self.run_inner(false)
    }

    #[cfg(test)]
    pub fn run_test_loop(&mut self) -> Result<()> {
        log::info!(
            "Warm daemon test loop started (PID: {}, socket: {:?})",
            self.pid(),
            self.socket_path()
        );
        detach_daemon_session();

        if let Some(ref profile) = self.state.config.hardware_profile {
            if let Err(e) = self.apply_daemon_cgroup(profile) {
                log::warn!("Failed to apply daemon cgroup: {:?}", e);
            }
        }

        self.run_inner(true)
    }

    fn run_inner(&mut self, is_test: bool) -> Result<()> {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()?;

        rt.block_on(async {
            let listener = self
                .listener
                .try_clone()
                .context("Failed to clone daemon listener")?;
            let async_listener = tokio::net::UnixListener::from_std(listener)
                .context("Failed to register daemon listener with tokio")?;
            let mut prune_interval = tokio::time::interval(if is_test {
                Duration::from_millis(100)
            } else {
                Duration::from_secs(1)
            });

            loop {
                tokio::select! {
                    accept_result = async_listener.accept() => {
                        match accept_result {
                            Ok((stream, _addr)) => {
                                if !self.state.running.load(Ordering::SeqCst) {
                                    break;
                                }

                                let std_stream = match stream.into_std() {
                                    Ok(s) => s,
                                    Err(e) => {
                                        log::error!("Failed to convert client stream: {:?}", e);
                                        continue;
                                    }
                                };
                                if let Err(e) = std_stream.set_nonblocking(false) {
                                    log::error!("Failed to set client stream to blocking: {:?}", e);
                                    continue;
                                }

                                let state = Arc::clone(&self.state);
                                std::thread::spawn(move || {
                                    let mut s = std_stream;
                                    if let Err(e) = handle_client(&state, &mut s) {
                                        if is_client_gone(&e) {
                                            log::debug!("Client disconnected mid-request: {:?}", e);
                                        } else {
                                            log::error!("Client handler error: {:?}", e);
                                            let _ = send_error(&mut s, &e.to_string());
                                        }
                                    }
                                });
                            }
                            Err(e) => {
                                log::error!("Accept error: {:?}", e);
                            }
                        }
                    }
                    _ = prune_interval.tick() => {
                        let pruned = self.state.prune_dead_children();
                        if pruned > 0 {
                            log::debug!("Pruned {} dead children", pruned);
                        }
                        self.state.check_idle_freeze();
                    }
                }
                if !self.state.running.load(Ordering::SeqCst) {
                    break;
                }
            }

            Ok::<(), anyhow::Error>(())
        })?;

        self.cleanup()?;
        Ok(())
    }

    fn cleanup(&mut self) -> Result<()> {
        log::info!("Cleaning up warm daemon resources");
        self.state.running.store(false, Ordering::SeqCst);

        let mother_raw = self.state.mother_pid.swap(0, Ordering::SeqCst);
        if mother_raw > 0 {
            let mother_pid = Pid::from_raw(mother_raw);
            let _ = nix::sys::signal::kill(mother_pid, nix::sys::signal::Signal::SIGKILL);
            let _ = nix::sys::wait::waitpid(mother_pid, None);
        }

        if let Some(mother_fd) = self.state.mother_fd.lock().unwrap().take() {
            let _ = mother_fd.shutdown(std::net::Shutdown::Both);
        }
        let _ = self.state.mother_writer.lock().unwrap().take();
        if let Some(handle) = self.mother_reader_handle.take() {
            let _ = handle.join();
        }
        if let Some(handle) = self.metrics_server_handle.take() {
            let _ = handle.join();
        }
        let waiters: Vec<_> = self
            .state
            .mother_pending
            .lock()
            .unwrap()
            .drain()
            .map(|(_, w)| w)
            .collect();
        for waiter in waiters {
            waiter.notify(Err(anyhow::anyhow!("warm daemon shutting down")));
        }

        if let Some(ref cgroup) = self.state.mother_cgroup {
            let _ = cgroup.destroy();
        }

        let sessions: Vec<ActiveSession> = {
            let mut locked_sessions = self.state.active_sessions.lock().unwrap();
            locked_sessions.drain().map(|(_, s)| s).collect()
        };
        for session in sessions {
            let _ = kill(session.mother_pid, Signal::SIGKILL);
            let _ = nix::sys::wait::waitpid(session.mother_pid, None);
            if let Some(cgroup) = session.mother_cgroup {
                let _ = cgroup.destroy();
            }
        }

        if self.state.config.socket_path.exists() {
            fs::remove_file(&self.state.config.socket_path).ok();
        }

        let mut locked_children = self.state.children.lock().unwrap();
        for (pid, child) in locked_children.drain() {
            let raw_pid = nix::unistd::Pid::from_raw(pid as i32);
            let _ = nix::sys::signal::kill(raw_pid, nix::sys::signal::Signal::SIGTERM);
            let mut reaped = false;
            for _ in 0..20 {
                match nix::sys::wait::waitpid(raw_pid, Some(nix::sys::wait::WaitPidFlag::WNOHANG)) {
                    Ok(nix::sys::wait::WaitStatus::StillAlive) => {
                        std::thread::sleep(std::time::Duration::from_millis(50));
                    }
                    Ok(_) | Err(nix::errno::Errno::ECHILD) => {
                        reaped = true;
                        break;
                    }
                    Err(_) => {}
                }
            }
            if !reaped {
                let _ = nix::sys::signal::kill(raw_pid, nix::sys::signal::Signal::SIGKILL);
                let _ = nix::sys::wait::waitpid(raw_pid, None);
            }
            if let Some(cgroup) = child.cgroup {
                let _ = cgroup.destroy();
            }
        }

        Ok(())
    }
}

impl Drop for WarmDaemon {
    fn drop(&mut self) {
        let _ = self.cleanup();
        // The pool's writable layer lives in this daemon's mount namespace, so
        // it is already unmounted by the time the mother is gone. Only the host
        // directory is left to remove.
        crate::layer::remove(&crate::layer::pool_layer_dir(
            &self.state.config.layers_path,
            &self.state.config.image,
        ));
    }
}

fn validate_and_translate_cwd(config: &DaemonConfig, cwd: Option<&str>) -> Result<String> {
    if let Some(cwd) = cwd {
        let cwd_path = PathBuf::from(cwd);
        let canonical_cwd = cwd_path
            .canonicalize()
            .with_context(|| format!("Failed to canonicalize cwd: {}", cwd))?;
        if !canonical_cwd.starts_with(&config.rootfs_path) {
            anyhow::bail!("cwd escapes rootfs boundary: {}", cwd);
        }
        let relative = canonical_cwd
            .strip_prefix(&config.rootfs_path)
            .expect("cwd boundary checked above");
        if relative.as_os_str().is_empty() {
            Ok("/".to_string())
        } else {
            Ok(format!("/{}", relative.display()))
        }
    } else {
        Ok("/".to_string())
    }
}

fn validate_command_in_rootfs(config: &DaemonConfig, command: &str) -> Result<()> {
    if !is_safe_command(command) {
        anyhow::bail!("Invalid command: contains unsafe characters");
    }
    let cmd_path = PathBuf::from(command);
    if command.contains("..") {
        anyhow::bail!("command contains path traversal: {}", command);
    }
    let full_path = if cmd_path.is_absolute() {
        config
            .rootfs_path
            .join(cmd_path.strip_prefix("/").unwrap_or(&cmd_path))
    } else if command.contains('/') {
        config.rootfs_path.join(&cmd_path)
    } else {
        ["bin", "usr/bin", "sbin", "usr/sbin"]
            .iter()
            .map(|dir| config.rootfs_path.join(dir).join(&cmd_path))
            .find(|candidate| candidate.symlink_metadata().is_ok())
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "command not found in rootfs PATH: {} (searched {:?})",
                    command,
                    config.rootfs_path
                )
            })?
    };
    if full_path.symlink_metadata().is_err() {
        anyhow::bail!(
            "command not found in rootfs: {} (looked at {:?})",
            command,
            full_path
        );
    }
    Ok(())
}

fn handle_client(state: &Arc<DaemonState>, stream: &mut UnixStream) -> Result<()> {
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .ok();
    stream
        .set_write_timeout(Some(std::time::Duration::from_secs(5)))
        .ok();

    #[cfg(unix)]
    {
        use nix::sys::socket::{getsockopt, sockopt::PeerCredentials};
        use nix::unistd::getuid;
        let cred =
            getsockopt(&*stream, PeerCredentials).context("Failed to get peer credentials")?;
        let current_uid = getuid().as_raw();
        if cred.uid() != current_uid && cred.uid() != 0 {
            anyhow::bail!(
                "Connection rejected: peer UID {} does not match current UID {} (expected same user or root)",
                cred.uid(),
                current_uid
            );
        }
    }

    let mut fds: Vec<RawFd> = Vec::new();
    let msg = read_message_with_fds(stream, &mut fds)?;

    match msg.msg_type {
        MessageType::Exec => handle_exec(state, stream, &msg.payload, &fds),
        MessageType::Attach => {
            close_fds(&fds);
            handle_attach(state, stream, &msg.payload)
        }
        MessageType::Detach => {
            close_fds(&fds);
            handle_detach(state, stream, &msg.payload)
        }
        MessageType::SessionList => {
            close_fds(&fds);
            handle_session_list(state, stream)
        }
        MessageType::Signal => {
            close_fds(&fds);
            handle_signal(state, stream, &msg.payload)
        }
        MessageType::Freeze => {
            close_fds(&fds);
            handle_freeze(state, stream, &msg.payload)
        }
        MessageType::Unfreeze => {
            close_fds(&fds);
            handle_unfreeze(state, stream, &msg.payload)
        }
        MessageType::HealthCheck => {
            close_fds(&fds);
            handle_health_check(state, stream)
        }
        MessageType::GetMetrics => {
            close_fds(&fds);
            handle_get_metrics(state, stream)
        }
        MessageType::Shutdown => {
            close_fds(&fds);
            state.running.store(false, Ordering::SeqCst);
            send_response(
                stream,
                MessageType::ExecResponse,
                &ExecResponse {
                    exit_code: 0,
                    pid: 0,
                    error: None,
                },
            )
        }
        _ => {
            close_fds(&fds);
            let error = format!("Unknown message type: {:?}", msg.msg_type);
            send_error(stream, &error)
        }
    }
}

fn handle_exec(
    state: &Arc<DaemonState>,
    stream: &mut UnixStream,
    payload: &[u8],
    fds: &[RawFd],
) -> Result<()> {
    let start = Instant::now();
    let request = parse_exec_request(payload)?;

    if let Some(ref session_name) = request.session {
        close_fds(fds);
        handle_session_exec(state, stream, &request, session_name)
    } else {
        let (response, success) = match execute_command(state, &request, fds, stream) {
            Ok(response) => (response, true),
            Err(e) => {
                let response = ExecResponse {
                    exit_code: 127,
                    pid: 0,
                    error: Some(e.to_string()),
                };
                (response, false)
            }
        };

        let latency_ms = start.elapsed().as_millis() as u64;
        state.record_request(latency_ms, success);
        close_fds(fds);
        send_response(stream, MessageType::ExecResponse, &response)
    }
}

fn extract_host_pid_from_pidfd(pidfd: RawFd) -> Option<u32> {
    let path = format!("/proc/self/fdinfo/{}", pidfd);
    let content = std::fs::read_to_string(path).ok()?;
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("Pid:\t") {
            return rest.trim().parse::<u32>().ok();
        } else if let Some(rest) = line.strip_prefix("Pid:") {
            return rest.trim().parse::<u32>().ok();
        }
    }
    None
}

fn handle_session_exec(
    state: &Arc<DaemonState>,
    stream: &mut UnixStream,
    request: &ExecRequest,
    session_name: &str,
) -> Result<()> {
    SessionStore::validate_name(session_name)?;

    {
        let sessions = state.active_sessions.lock().unwrap();
        if sessions.len() >= state.config.max_sessions {
            anyhow::bail!(
                "Daemon active session capacity reached (max {})",
                state.config.max_sessions
            );
        }
        if sessions.contains_key(session_name) {
            anyhow::bail!("Session '{}' already exists and is active", session_name);
        }
    }

    if let Ok(Some(existing)) = SessionStore::load_meta(session_name) {
        if crate::session::session_is_alive(&existing) {
            anyhow::bail!("Session '{}' already exists and is active", session_name);
        }
    }

    let pty = super::pty::PtySession::open_raw(None).context("Failed to allocate daemon PTY")?;
    let (master_fd, slave_fd) = pty.into_raw_parts();

    struct FdGuard(Option<RawFd>);
    impl Drop for FdGuard {
        fn drop(&mut self) {
            if let Some(fd) = self.0.take() {
                if fd >= 0 {
                    let _ = nix::unistd::close(fd);
                }
            }
        }
    }

    struct MotherGuard {
        pid: Option<Pid>,
        cgroup: Option<CgroupManager>,
    }
    impl Drop for MotherGuard {
        fn drop(&mut self) {
            if let Some(pid) = self.pid.take() {
                let _ = kill(pid, Signal::SIGKILL);
                let _ = nix::sys::wait::waitpid(pid, None);
            }
            if let Some(cgroup) = self.cgroup.take() {
                let _ = cgroup.destroy();
            }
        }
    }

    struct FdVecGuard(Vec<RawFd>);
    impl Drop for FdVecGuard {
        fn drop(&mut self) {
            if !self.0.is_empty() {
                close_fds(&self.0);
                self.0.clear();
            }
        }
    }

    let pty_master = Arc::new(unsafe { OwnedFd::from_raw_fd(master_fd) });
    let slave_guard = FdGuard(Some(slave_fd));

    if let Ok(flags) = nix::fcntl::fcntl(&pty_master, nix::fcntl::FcntlArg::F_GETFL) {
        let mut oflags = nix::fcntl::OFlag::from_bits_truncate(flags);
        oflags.insert(nix::fcntl::OFlag::O_NONBLOCK);
        let _ = nix::fcntl::fcntl(&pty_master, nix::fcntl::FcntlArg::F_SETFL(oflags));
    }

    let chroot_cwd = validate_and_translate_cwd(&state.config, request.cwd.as_deref())?;
    validate_command_in_rootfs(&state.config, &request.command)?;

    let mut mother_request = request.clone();
    mother_request.env.remove(PROFILE_ENV);
    mother_request
        .env
        .insert("PHANTOM_WARM".to_string(), "1".to_string());
    mother_request
        .env
        .insert("PHANTOM_DAEMON_ID".to_string(), state.daemon_id.to_string());
    let rootfs_str = state.config.rootfs_path.to_string_lossy();
    if !rootfs_str.is_empty() && rootfs_str != "/" {
        mother_request
            .env
            .insert("PHANTOM_ROOTFS".to_string(), rootfs_str.into_owned());
    }
    mother_request.cwd = Some(chroot_cwd);

    let payload = serialize_exec_request(&mother_request)?;

    let session_cgroup_name = format!("phantom_warm_mother_{}_{}", state.daemon_id, session_name);
    // A session keeps its writable layer on disk so files survive detach,
    // attach and pause. Anything left by a crashed session is discarded first:
    // the store says the session is dead, so its layer is garbage.
    let session_layer = crate::layer::session_layer_dir(&state.config.layers_path, session_name);
    crate::layer::remove(&session_layer);
    let (mother_pid, mother_stream, mother_cgroup) = spawn_mother_process(
        &state.config,
        &session_cgroup_name,
        None,
        Some((session_layer, LayerKind::Disk)),
    )?;
    let mut mother_guard = MotherGuard {
        pid: Some(mother_pid),
        cgroup: mother_cgroup,
    };

    write_message_with_fds(
        &mother_stream,
        &Message::new(MessageType::Exec, payload),
        &[slave_fd, slave_fd, slave_fd],
    )
    .context("Failed to send request to warm mother")?;

    drop(slave_guard);

    let mut started_fds = FdVecGuard(Vec::new());
    let started_msg = read_message_with_fds(&mother_stream, &mut started_fds.0)
        .context("Failed to read start confirmation from mother")?;
    let started_resp = parse_exec_response(&started_msg.payload)?;
    let (command_pid, command_pid_is_host) = if let Some(&pfd) = started_fds.0.first() {
        let host_pid = extract_host_pid_from_pidfd(pfd);
        drop(started_fds);
        match host_pid {
            Some(pid) => (pid, true),
            None => (started_resp.pid, false),
        }
    } else {
        drop(started_fds);
        (started_resp.pid, false)
    };

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();

    let meta = SessionMeta {
        name: session_name.to_string(),
        image: state.config.image.clone(),
        profile: Some(state.config.security_profile.clone()),
        daemon_pid: std::process::id(),
        command_pid,
        socket: state.config.socket_path.clone(),
        pty: true,
        state: if request.detach {
            SessionState::Detached
        } else {
            SessionState::Running
        },
        created_at: now,
        last_attached: now,
        exit_code: None,
        freeze_after: request.freeze_after,
    };
    let ring_buffer = Arc::new(Mutex::new(RingBuffer::new(RING_BUFFER_CAPACITY)));
    let (client_relay_daemon, client_relay_client) = if !request.detach {
        let (d, c) = UnixStream::pair()?;
        d.set_nonblocking(true)?;
        c.set_nonblocking(true)?;
        (Some(d), Some(c))
    } else {
        (None, None)
    };

    let mother_cgroup = mother_guard.cgroup.take();
    let mut active = ActiveSession {
        name: session_name.to_string(),
        command_pid,
        command_pid_is_host,
        mother_pid,
        mother_cgroup,
        pty_master: Arc::clone(&pty_master),
        ring_buffer: Arc::clone(&ring_buffer),
        is_attached: !request.detach,
        freeze_after: request.freeze_after,
        last_detached: if request.detach {
            Some(Instant::now())
        } else {
            None
        },
        exit_code: None,
        image: state.config.image.clone(),
        profile: Some(state.config.security_profile.clone()),
        is_frozen: false,
        client_relay: client_relay_daemon,
        exit_tx: None,
    };

    {
        let mut sessions = state.active_sessions.lock().unwrap();
        if sessions.len() >= state.config.max_sessions {
            mother_guard.cgroup = active.mother_cgroup.take();
            drop(sessions);
            drop(mother_guard);
            crate::layer::remove(&crate::layer::session_layer_dir(
                &state.config.layers_path,
                session_name,
            ));
            anyhow::bail!(
                "Daemon active session capacity reached (max {})",
                state.config.max_sessions
            );
        }
        if sessions.contains_key(session_name) {
            mother_guard.cgroup = active.mother_cgroup.take();
            drop(sessions);
            drop(mother_guard);
            anyhow::bail!("Session '{}' already exists and is active", session_name);
        }
        sessions.insert(session_name.to_string(), active);
    }

    if let Err(e) = SessionStore::create(meta) {
        let removed = state.active_sessions.lock().unwrap().remove(session_name);
        if let Some(mut s) = removed {
            mother_guard.cgroup = s.mother_cgroup.take();
        }
        drop(mother_guard);
        crate::layer::remove(&crate::layer::session_layer_dir(
            &state.config.layers_path,
            session_name,
        ));
        return Err(e);
    }

    // Ownership of mother_pid and mother_cgroup has moved into active_sessions.
    // pty_master is ref-counted via Arc<OwnedFd> and closes only after all
    // holders (active_sessions, drainer, attached relay) drop their clones.
    mother_guard.pid = None;

    let state_drain = Arc::clone(state);
    let rb_drain = Arc::clone(&ring_buffer);
    let drain_name = session_name.to_string();
    let drain_master = Arc::clone(&pty_master);
    std::thread::spawn(move || {
        pty_drainer_loop(state_drain, drain_name, drain_master, rb_drain);
    });

    let state_waiter = Arc::clone(state);
    let waiter_name = session_name.to_string();
    std::thread::spawn(move || {
        mother_waiter_loop(state_waiter, waiter_name, mother_stream);
    });

    if request.detach {
        send_response(
            stream,
            MessageType::ExecResponse,
            &ExecResponse {
                exit_code: 0,
                pid: command_pid,
                error: None,
            },
        )?;
        Ok(())
    } else {
        let relay_client = client_relay_client.unwrap();
        let ack = Message::new(MessageType::Attach, vec![]);
        if let Err(e) = write_message_with_fds(stream, &ack, &[relay_client.as_raw_fd()]) {
            let mut session_guard = state.active_sessions.lock().unwrap();
            if let Some(session) = session_guard.get_mut(session_name) {
                session.is_attached = false;
                session.client_relay = None;
                session.last_detached = Some(Instant::now());
            }
            return Err(e);
        }
        drop(relay_client);

        run_attached_client_relay(state, stream, session_name)
    }
}

fn execute_command(
    state: &Arc<DaemonState>,
    request: &ExecRequest,
    stdio: &[RawFd],
    client: &UnixStream,
) -> Result<ExecResponse> {
    if !is_safe_command(&request.command) {
        anyhow::bail!("Invalid command: contains unsafe characters");
    }

    let profile_name = request
        .env
        .get(PROFILE_ENV)
        .map(String::as_str)
        .unwrap_or(state.config.security_profile.as_str());
    if profile_name != state.config.security_profile {
        anyhow::bail!(
            "{} warm pool '{}' is bound to profile '{}' but request asked for '{}'",
            PROFILE_MISMATCH_MARKER,
            state.config.mother_name,
            state.config.security_profile,
            profile_name
        );
    }

    let chroot_cwd = validate_and_translate_cwd(&state.config, request.cwd.as_deref())?;
    validate_command_in_rootfs(&state.config, &request.command)?;

    let mut mother_request = request.clone();
    mother_request.env.remove(PROFILE_ENV);
    mother_request
        .env
        .insert("PHANTOM_WARM".to_string(), "1".to_string());
    mother_request
        .env
        .insert("PHANTOM_DAEMON_ID".to_string(), state.daemon_id.to_string());
    let rootfs_str = state.config.rootfs_path.to_string_lossy();
    if !rootfs_str.is_empty() && rootfs_str != "/" {
        mother_request
            .env
            .insert("PHANTOM_ROOTFS".to_string(), rootfs_str.into_owned());
    }
    mother_request.cwd = Some(chroot_cwd);

    let mut payload = serialize_exec_request(&mother_request)?;
    let req_id = state.mother_next_req_id.fetch_add(1, Ordering::Relaxed);
    payload.extend_from_slice(&req_id.to_le_bytes());

    let raw_eventfd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
    if raw_eventfd < 0 {
        return Err(std::io::Error::last_os_error()).context("Failed to create waiter eventfd");
    }
    let wake_fd = Arc::new(unsafe { OwnedFd::from_raw_fd(raw_eventfd) });
    let (tx, rx) = std::sync::mpsc::sync_channel::<Result<Message>>(1);

    struct PendingGuard<'a> {
        pending: &'a Arc<Mutex<MotherPendingMap>>,
        req_id: u64,
        armed: bool,
    }
    impl Drop for PendingGuard<'_> {
        fn drop(&mut self) {
            if self.armed {
                self.pending.lock().unwrap().remove(&self.req_id);
            }
        }
    }

    state.mother_pending.lock().unwrap().insert(
        req_id,
        MotherWaiter {
            tx,
            wake_fd: Arc::clone(&wake_fd),
        },
    );
    let mut pending_guard = PendingGuard {
        pending: &state.mother_pending,
        req_id,
        armed: true,
    };

    // Only hold the writer lock for the duration of sendmsg, never while
    // waiting for the child process to run or exit.
    {
        let mother_guard = state.mother_writer.lock().unwrap();
        let mother_stream = mother_guard
            .as_ref()
            .context("warm mother is not running")?;
        write_message_with_fds(
            mother_stream,
            &Message::new(MessageType::Exec, payload),
            stdio,
        )
        .context("Failed to send request to warm mother")?;
    }

    let response = await_mother_response_pipelined(
        req_id,
        rx,
        wake_fd.as_ref(),
        &state.mother_writer,
        &state.mother_pending,
        client,
    )
    .context("Failed to read response from warm mother")?;
    pending_guard.armed = false;

    if !matches!(
        response.msg_type,
        MessageType::ExecResponse | MessageType::Error
    ) {
        anyhow::bail!(
            "Unexpected response type from warm mother: {:?}",
            response.msg_type
        );
    }

    parse_exec_response(&response.payload)
}

fn pty_drainer_loop(
    state: Arc<DaemonState>,
    session_name: String,
    pty_master: Arc<OwnedFd>,
    ring_buffer: Arc<Mutex<RingBuffer>>,
) {
    let master_fd = pty_master.as_raw_fd();
    let mut buf = [0u8; 4096];
    loop {
        if !state.running.load(Ordering::SeqCst) {
            break;
        }
        let mut pfd = libc::pollfd {
            fd: master_fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let ret = unsafe { libc::poll(&mut pfd, 1, 100) };
        if ret < 0 {
            if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }

        {
            let session_guard = state.active_sessions.lock().unwrap();
            if !session_guard.contains_key(&session_name) {
                break;
            }
        }

        if ret > 0 && (pfd.revents & libc::POLLIN) != 0 {
            let mut eof = false;
            loop {
                match nix::unistd::read(
                    unsafe { std::os::fd::BorrowedFd::borrow_raw(master_fd) },
                    &mut buf,
                ) {
                    Ok(0) => {
                        eof = true;
                        break;
                    }
                    Ok(n) => {
                        let data = &buf[..n];
                        ring_buffer.lock().unwrap().push(data);

                        let mut session_guard = state.active_sessions.lock().unwrap();
                        if let Some(session) = session_guard.get_mut(&session_name) {
                            if let Some(ref mut relay) = session.client_relay {
                                let _ = relay.write_all(data);
                            }
                        }
                    }
                    Err(nix::errno::Errno::EAGAIN) => break,
                    Err(nix::errno::Errno::EINTR) => continue,
                    Err(nix::errno::Errno::EIO) => {
                        eof = true;
                        break;
                    }
                    Err(_) => break,
                }
            }
            if eof {
                break;
            }
        }

        if ret > 0 && (pfd.revents & (libc::POLLHUP | libc::POLLERR)) != 0 {
            break;
        }
    }
}

/// Reap a session mother, killing it only if it ignores the closed channel.
///
/// The mother owns the session's mount namespace, so its exit is the point at
/// which the overlay no longer pins the layer's work directory.
fn reap_mother(mother: Pid) {
    for _ in 0..100 {
        match nix::sys::wait::waitpid(mother, Some(nix::sys::wait::WaitPidFlag::WNOHANG)) {
            Ok(nix::sys::wait::WaitStatus::StillAlive) => {
                std::thread::sleep(Duration::from_millis(10));
            }
            // Reaped, or already gone (ECHILD).
            _ => return,
        }
    }
    let _ = kill(mother, Signal::SIGKILL);
    let _ = nix::sys::wait::waitpid(mother, None);
}

fn mother_waiter_loop(
    state: Arc<DaemonState>,
    session_name: String,
    mut mother_stream: UnixStream,
) {
    let final_resp = match read_message(&mut mother_stream) {
        Ok(msg) => parse_exec_response(&msg.payload).ok(),
        Err(_) => None,
    };

    let exit_code = final_resp.map(|r| r.exit_code).unwrap_or(127);

    let session_opt = {
        let mut session_guard = state.active_sessions.lock().unwrap();
        if let Some(session) = session_guard.get_mut(&session_name) {
            session.exit_code = Some(exit_code);
            if let Some(tx) = session.exit_tx.take() {
                let _ = tx.try_send(exit_code);
            }
        }
        session_guard.remove(&session_name)
    };

    // The mother holds this session's overlay mount. Close the protocol
    // channel, then reap it: the layer below cannot be deleted while the
    // mount still pins its work directory.
    drop(mother_stream);
    if let Some(session) = session_opt {
        if let Some(cgroup) = session.mother_cgroup {
            let _ = cgroup.destroy();
        }
        reap_mother(session.mother_pid);
    }

    let _ = SessionStore::set_dead(&session_name, exit_code);

    // The command is gone, so is the reason to keep its writable layer. The
    // namespace that held the mount died with the mother; only host files
    // remain and they belong to nobody now.
    crate::layer::remove(&crate::layer::session_layer_dir(
        &state.config.layers_path,
        &session_name,
    ));

    let pool_path = crate::fragment_pool::pool_dir(&state.config.image);
    if let Ok(mut pool) = crate::fragment_pool::FragmentPool::load_from_path(&pool_path) {
        let _ = pool.release_session_pid(std::process::id(), &session_name);
    }
}

fn run_attached_client_relay(
    state: &Arc<DaemonState>,
    stream: &mut UnixStream,
    session_name: &str,
) -> Result<()> {
    let stream_fd = stream.as_raw_fd();
    let (exit_tx, exit_rx) = std::sync::mpsc::sync_channel::<i32>(1);
    let (pty_master, command_pid, command_pid_is_host, already_exited) = {
        let mut session_guard = state.active_sessions.lock().unwrap();
        let Some(s) = session_guard.get_mut(session_name) else {
            if let Ok(Some(meta)) = SessionStore::load_meta(session_name) {
                if let Some(code) = meta.exit_code {
                    send_response(
                        stream,
                        MessageType::ExecResponse,
                        &ExecResponse {
                            exit_code: code,
                            pid: meta.command_pid,
                            error: None,
                        },
                    )?;
                    return Ok(());
                }
            }
            anyhow::bail!("Session gone");
        };
        let exited = s.exit_code;
        if exited.is_none() {
            s.exit_tx = Some(exit_tx);
        }
        (
            Arc::clone(&s.pty_master),
            s.command_pid,
            s.command_pid_is_host,
            exited,
        )
    };
    if let Some(code) = already_exited {
        send_response(
            stream,
            MessageType::ExecResponse,
            &ExecResponse {
                exit_code: code,
                pid: command_pid,
                error: None,
            },
        )?;
        return Ok(());
    }
    let master_fd = pty_master.as_raw_fd();

    loop {
        if !state.running.load(Ordering::SeqCst) {
            break;
        }
        match exit_rx.try_recv() {
            Ok(code) => {
                send_response(
                    stream,
                    MessageType::ExecResponse,
                    &ExecResponse {
                        exit_code: code,
                        pid: command_pid,
                        error: None,
                    },
                )?;
                break;
            }
            Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                let maybe_code = {
                    let session_guard = state.active_sessions.lock().unwrap();
                    session_guard.get(session_name).and_then(|s| s.exit_code)
                }
                .or_else(|| {
                    SessionStore::load_meta(session_name)
                        .ok()
                        .flatten()
                        .and_then(|m| m.exit_code)
                });
                if let Some(code) = maybe_code {
                    send_response(
                        stream,
                        MessageType::ExecResponse,
                        &ExecResponse {
                            exit_code: code,
                            pid: command_pid,
                            error: None,
                        },
                    )?;
                }
                break;
            }
            Err(std::sync::mpsc::TryRecvError::Empty) => {}
        }

        let mut pfds = [libc::pollfd {
            fd: stream_fd,
            events: libc::POLLIN,
            revents: 0,
        }];

        let ret = unsafe { libc::poll(pfds.as_mut_ptr(), 1, 100) };
        if ret < 0 {
            if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }

        if ret > 0 && (pfds[0].revents & libc::POLLIN) != 0 {
            let mut fds = Vec::new();
            match read_message_with_fds(stream, &mut fds) {
                Ok(msg) => match msg.msg_type {
                    MessageType::Resize => {
                        close_fds(&fds);
                        if msg.payload.len() >= 4 {
                            let rows = u16::from_le_bytes([msg.payload[0], msg.payload[1]]);
                            let cols = u16::from_le_bytes([msg.payload[2], msg.payload[3]]);
                            let ws = libc::winsize {
                                ws_row: rows,
                                ws_col: cols,
                                ws_xpixel: 0,
                                ws_ypixel: 0,
                            };
                            unsafe {
                                libc::ioctl(master_fd, libc::TIOCSWINSZ, &ws);
                            }
                            if command_pid_is_host && command_pid > 0 {
                                let _ = kill(Pid::from_raw(command_pid as i32), Signal::SIGWINCH);
                            }
                        }
                    }
                    MessageType::Signal => {
                        close_fds(&fds);
                        if let Some(&signo) = msg.payload.first() {
                            if command_pid_is_host && command_pid > 0 {
                                if let Ok(sig) = Signal::try_from(signo as i32) {
                                    let _ = kill(Pid::from_raw(command_pid as i32), sig);
                                }
                            }
                        }
                    }
                    MessageType::Detach => {
                        close_fds(&fds);
                        break;
                    }
                    _ => {
                        close_fds(&fds);
                    }
                },
                Err(_) => {
                    close_fds(&fds);
                    break;
                }
            }
        }

        // Check if relay stream has incoming data from client to master
        {
            let mut session_guard = state.active_sessions.lock().unwrap();
            if let Some(session) = session_guard.get_mut(session_name) {
                if let Some(ref mut relay) = session.client_relay {
                    let mut inbuf = [0u8; 1024];
                    match relay.read(&mut inbuf) {
                        Ok(0) => break,
                        Ok(n) => {
                            let _ = nix::unistd::write(
                                unsafe { std::os::fd::BorrowedFd::borrow_raw(master_fd) },
                                &inbuf[..n],
                            );
                        }
                        Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                        Err(_) => break,
                    }
                }
            }
        }

        if ret > 0 && (pfds[0].revents & (libc::POLLHUP | libc::POLLERR)) != 0 {
            break;
        }
    }

    {
        let mut session_guard = state.active_sessions.lock().unwrap();
        if let Some(session) = session_guard.get_mut(session_name) {
            session.is_attached = false;
            session.client_relay = None;
            session.exit_tx = None;
            session.last_detached = Some(Instant::now());
            if session.exit_code.is_none() {
                let _ = SessionStore::update_state(session_name, SessionState::Detached);
            }
        }
    }

    Ok(())
}

fn handle_attach(state: &Arc<DaemonState>, stream: &mut UnixStream, payload: &[u8]) -> Result<()> {
    let session_name = String::from_utf8_lossy(payload).trim().to_string();

    let (_master_fd, _command_pid, ring_buffer) = {
        let mut session_guard = state.active_sessions.lock().unwrap();
        let session = match session_guard.get_mut(&session_name) {
            Some(s) if s.exit_code.is_none() => s,
            _ => {
                if let Ok(Some(dead_meta)) = SessionStore::load_meta(&session_name) {
                    if dead_meta.state == SessionState::Dead || dead_meta.exit_code.is_some() {
                        let exit_code = dead_meta.exit_code.unwrap_or(0);
                        let pid = dead_meta.command_pid;
                        let _ = SessionStore::delete_session(&session_name);
                        crate::layer::remove(&crate::layer::session_layer_dir(
                            &state.config.layers_path,
                            &session_name,
                        ));
                        session_guard.remove(&session_name);
                        send_response(
                            stream,
                            MessageType::ExecResponse,
                            &ExecResponse {
                                exit_code,
                                pid,
                                error: None,
                            },
                        )?;
                        return Ok(());
                    }
                }
                session_guard.remove(&session_name);
                send_error(stream, "session not found")?;
                return Ok(());
            }
        };

        if session.is_attached {
            send_error(stream, "session busy")?;
            return Ok(());
        }

        if session.is_frozen {
            if let Some(ref cg) = session.mother_cgroup {
                cg.unfreeze()
                    .map_err(|e| anyhow::anyhow!("failed to unfreeze cgroup: {:?}", e))?;
            }
            session.is_frozen = false;
        }

        session.is_attached = true;
        session.last_detached = None;

        (
            Arc::clone(&session.pty_master),
            session.command_pid,
            Arc::clone(&session.ring_buffer),
        )
    };

    let _ = SessionStore::new().update(&session_name, |m| {
        m.state = SessionState::Running;
        m.last_attached = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
    });

    let (relay_daemon, relay_client) = UnixStream::pair()?;
    relay_daemon.set_nonblocking(true)?;
    relay_client.set_nonblocking(true)?;

    let buffered = ring_buffer.lock().unwrap().to_vec();
    if !buffered.is_empty() {
        let _ = (&relay_daemon).write_all(&buffered);
    }

    {
        let mut session_guard = state.active_sessions.lock().unwrap();
        if let Some(session) = session_guard.get_mut(&session_name) {
            session.client_relay = Some(relay_daemon);
        }
    }

    let ack = Message::new(MessageType::Attach, vec![]);
    if let Err(e) = write_message_with_fds(stream, &ack, &[relay_client.as_raw_fd()]) {
        let mut session_guard = state.active_sessions.lock().unwrap();
        if let Some(session) = session_guard.get_mut(&session_name) {
            session.is_attached = false;
            session.client_relay = None;
            session.last_detached = Some(Instant::now());
        }
        return Err(e);
    }
    drop(relay_client);

    run_attached_client_relay(state, stream, &session_name)
}

fn handle_detach(state: &Arc<DaemonState>, stream: &mut UnixStream, payload: &[u8]) -> Result<()> {
    let target_name = String::from_utf8_lossy(payload).trim().to_string();
    let mut session_guard = state.active_sessions.lock().unwrap();
    let session = if !target_name.is_empty() {
        session_guard.get_mut(&target_name)
    } else {
        session_guard.values_mut().next()
    };
    if let Some(session) = session {
        session.is_attached = false;
        session.client_relay = None;
        session.last_detached = Some(Instant::now());
        let _ = SessionStore::update_state(&session.name, SessionState::Detached);
    }
    send_response(
        stream,
        MessageType::ExecResponse,
        &ExecResponse {
            exit_code: 0,
            pid: 0,
            error: None,
        },
    )
}

fn handle_session_list(state: &Arc<DaemonState>, stream: &mut UnixStream) -> Result<()> {
    let session_guard = state.active_sessions.lock().unwrap();
    let names: Vec<String> = session_guard.keys().cloned().collect();
    let payload = serde_json::to_vec(&names).unwrap_or_default();
    let msg = Message::new(MessageType::SessionListResponse, payload);
    write_message(stream, &msg)
}

fn handle_signal(state: &Arc<DaemonState>, stream: &mut UnixStream, payload: &[u8]) -> Result<()> {
    if payload.is_empty() {
        return send_error(stream, "empty signal payload");
    }
    let signo = payload[0] as i32;
    let target_name = if payload.len() > 1 {
        String::from_utf8_lossy(&payload[1..]).trim().to_string()
    } else {
        String::new()
    };

    let session_guard = state.active_sessions.lock().unwrap();
    let session = if !target_name.is_empty() {
        session_guard.get(&target_name)
    } else {
        session_guard.values().next()
    };
    if let Some(session) = session {
        if !session.command_pid_is_host || session.command_pid == 0 {
            return send_error(
                stream,
                "cannot safely signal session: host PID unavailable (no pidfd)",
            );
        }
        if let Ok(sig) = Signal::try_from(signo) {
            let _ = kill(Pid::from_raw(session.command_pid as i32), sig);
        }
        return send_response(
            stream,
            MessageType::ExecResponse,
            &ExecResponse {
                exit_code: 0,
                pid: session.command_pid,
                error: None,
            },
        );
    }
    send_error(stream, "no active session to signal")
}

fn handle_freeze(state: &Arc<DaemonState>, stream: &mut UnixStream, payload: &[u8]) -> Result<()> {
    let target_name = String::from_utf8_lossy(payload).trim().to_string();
    let mut sessions_guard = state.active_sessions.lock().unwrap();

    let session = if !target_name.is_empty() {
        match sessions_guard.get_mut(&target_name) {
            Some(s) => s,
            None => return send_error(stream, &format!("session '{}' not found", target_name)),
        }
    } else if sessions_guard.len() == 1 {
        sessions_guard.values_mut().next().unwrap()
    } else if sessions_guard.is_empty() {
        return send_error(stream, "no active session to freeze");
    } else {
        return send_error(stream, "multiple active sessions: specify session name");
    };

    if session.is_attached {
        return send_error(stream, "cannot pause attached session: detach first");
    }
    if session.is_frozen {
        return send_response(
            stream,
            MessageType::ExecResponse,
            &ExecResponse {
                exit_code: 0,
                pid: session.command_pid,
                error: None,
            },
        );
    }
    if let Some(ref cg) = session.mother_cgroup {
        match cg.freeze() {
            Ok(()) => {
                if !cg.is_frozen().unwrap_or(false) {
                    return send_error(
                        stream,
                        "freeze controller rejected freeze: cgroup.freeze is not 1",
                    );
                }
                session.is_frozen = true;
                let _ = SessionStore::update_state(&session.name, SessionState::Frozen);
                send_response(
                    stream,
                    MessageType::ExecResponse,
                    &ExecResponse {
                        exit_code: 0,
                        pid: session.command_pid,
                        error: None,
                    },
                )
            }
            Err(e) => send_error(stream, &format!("failed to freeze cgroup: {:?}", e)),
        }
    } else {
        send_error(stream, "no cgroup delegated for session")
    }
}

fn handle_unfreeze(
    state: &Arc<DaemonState>,
    stream: &mut UnixStream,
    payload: &[u8],
) -> Result<()> {
    let target_name = String::from_utf8_lossy(payload).trim().to_string();
    let mut sessions_guard = state.active_sessions.lock().unwrap();

    let session = if !target_name.is_empty() {
        match sessions_guard.get_mut(&target_name) {
            Some(s) => s,
            None => return send_error(stream, &format!("session '{}' not found", target_name)),
        }
    } else if sessions_guard.len() == 1 {
        sessions_guard.values_mut().next().unwrap()
    } else if sessions_guard.is_empty() {
        return send_error(stream, "no active session to unfreeze");
    } else {
        return send_error(stream, "multiple active sessions: specify session name");
    };

    if !session.is_frozen {
        return send_response(
            stream,
            MessageType::ExecResponse,
            &ExecResponse {
                exit_code: 0,
                pid: session.command_pid,
                error: None,
            },
        );
    }
    if let Some(ref cg) = session.mother_cgroup {
        match cg.unfreeze() {
            Ok(()) => {
                if cg.is_frozen().unwrap_or(false) {
                    return send_error(
                        stream,
                        "freeze controller rejected unfreeze: cgroup.freeze is still 1",
                    );
                }
                session.is_frozen = false;
                let target_state = if session.is_attached {
                    SessionState::Running
                } else {
                    SessionState::Detached
                };
                let _ = SessionStore::update_state(&session.name, target_state);
                send_response(
                    stream,
                    MessageType::ExecResponse,
                    &ExecResponse {
                        exit_code: 0,
                        pid: session.command_pid,
                        error: None,
                    },
                )
            }
            Err(e) => send_error(stream, &format!("failed to unfreeze cgroup: {:?}", e)),
        }
    } else {
        send_error(stream, "no cgroup delegated for session")
    }
}

fn handle_health_check(state: &Arc<DaemonState>, stream: &mut UnixStream) -> Result<()> {
    let response = format!(
        "OK pid={} children={}",
        std::process::id(),
        state.children.lock().unwrap().len()
    );
    let msg = Message::new(MessageType::HealthResponse, response.into_bytes());
    let data = msg.serialize()?;
    stream.write_all(&data)?;
    Ok(())
}

fn handle_get_metrics(state: &Arc<DaemonState>, stream: &mut UnixStream) -> Result<()> {
    let health = state.get_health_status();
    let prometheus = state.export_prometheus_metrics();

    let response = MetricsResponse {
        uptime_secs: health.uptime_secs,
        total_requests: health.total_requests,
        failed_requests: health.failed_requests,
        successful_requests: health.total_requests.saturating_sub(health.failed_requests),
        avg_response_time_ms: health.avg_response_time_ms,
        active_children: health.active_children,
        cgroup_active: health.cgroup_active,
        prometheus_metrics: prometheus,
    };

    let mut payload = Vec::new();
    payload.extend_from_slice(&response.uptime_secs.to_le_bytes());
    payload.extend_from_slice(&response.total_requests.to_le_bytes());
    payload.extend_from_slice(&response.failed_requests.to_le_bytes());
    payload.extend_from_slice(&response.successful_requests.to_le_bytes());
    payload.extend_from_slice(&response.avg_response_time_ms.to_bits().to_le_bytes());
    payload.extend_from_slice(&(response.active_children as u32).to_le_bytes());
    payload.push(if response.cgroup_active { 1 } else { 0 });

    let prometheus_bytes = response.prometheus_metrics.as_bytes();
    let prometheus_len = u16::try_from(prometheus_bytes.len()).map_err(|_| {
        anyhow::anyhow!(
            "Metrics payload too large for wire format: {} bytes (max {})",
            prometheus_bytes.len(),
            u16::MAX
        )
    })?;
    payload.extend_from_slice(&prometheus_len.to_le_bytes());
    payload.extend_from_slice(prometheus_bytes);

    let msg = Message::new(MessageType::MetricsResponse, payload);
    let data = msg.serialize()?;
    stream.write_all(&data)?;
    Ok(())
}

fn send_response(
    stream: &mut UnixStream,
    msg_type: MessageType,
    response: &ExecResponse,
) -> Result<()> {
    let msg = Message::new(msg_type, encode_exec_response(response));
    write_message(stream, &msg)
}

fn send_error(stream: &mut UnixStream, error: &str) -> Result<()> {
    let response = ExecResponse {
        exit_code: 127,
        pid: 0,
        error: Some(error.to_string()),
    };
    send_response(stream, MessageType::Error, &response)
}

pub fn send_v1_error(stream: &UnixStream, error: &str) -> Result<()> {
    let mut buf = Vec::new();
    buf.extend_from_slice(&PROTOCOL_MAGIC.to_le_bytes());
    buf.push(1);
    buf.push(MessageType::Error as u8);
    let payload = error.as_bytes();
    buf.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    buf.extend_from_slice(payload);
    (&*stream).write_all(&buf)?;
    Ok(())
}

pub fn exec_session_in_daemon(socket_path: &Path, request: &ExecRequest) -> Result<ExecResponse> {
    let payload = serialize_exec_request(request)?;
    let mut stream = UnixStream::connect(socket_path)
        .with_context(|| format!("Failed to connect to daemon at {:?}", socket_path))?;

    let msg = Message::new(MessageType::Exec, payload);
    write_message(&mut stream, &msg)?;

    let mut fds = Vec::new();
    let response = read_message_with_fds(&stream, &mut fds)?;

    if response.msg_type == MessageType::Error {
        close_fds(&fds);
        let err_msg = parse_exec_response(&response.payload)
            .ok()
            .and_then(|r| r.error)
            .unwrap_or_else(|| String::from_utf8_lossy(&response.payload).to_string());
        anyhow::bail!("{}", err_msg);
    }

    if request.detach {
        close_fds(&fds);
        if response.msg_type == MessageType::ExecResponse {
            let resp = parse_exec_response(&response.payload)?;
            if let Some(err) = resp.error {
                anyhow::bail!("{}", err);
            }
            return Ok(resp);
        }
        anyhow::bail!("Unexpected response from daemon: {:?}", response.msg_type);
    } else {
        if response.msg_type != MessageType::Attach || fds.is_empty() {
            close_fds(&fds);
            anyhow::bail!("Invalid attach response from daemon");
        }
        let relay_fd = fds[0];
        if fds.len() > 1 {
            close_fds(&fds[1..]);
        }
        let relay_stream = unsafe { UnixStream::from_raw_fd(relay_fd) };
        let _raw_guard = super::pty::RawTerminalGuard::enter();
        let (code, exited) = proxy_attached_session(&stream, &relay_stream)?;
        if !exited {
            anyhow::bail!("Connection to warm daemon closed before session exited");
        }
        if let Some(ref name) = request.session {
            let _ = crate::session::SessionStore::delete_session(name);
        }
        Ok(ExecResponse {
            exit_code: code,
            pid: 0,
            error: None,
        })
    }
}

#[allow(dead_code)]
pub fn freeze_session(socket_path: &Path, session_name: &str) -> Result<()> {
    let mut stream = UnixStream::connect(socket_path)
        .with_context(|| format!("Failed to connect to daemon at {:?}", socket_path))?;
    let msg = Message::new(MessageType::Freeze, session_name.as_bytes().to_vec());
    write_message(&mut stream, &msg)?;
    let resp = read_message(&mut stream)?;
    if resp.msg_type == MessageType::Error {
        let err = parse_exec_response(&resp.payload)
            .ok()
            .and_then(|r| r.error)
            .unwrap_or_else(|| String::from_utf8_lossy(&resp.payload).to_string());
        anyhow::bail!("{}", err);
    }
    Ok(())
}

pub fn unfreeze_session(socket_path: &Path, session_name: &str) -> Result<()> {
    let mut stream = UnixStream::connect(socket_path)
        .with_context(|| format!("Failed to connect to daemon at {:?}", socket_path))?;
    let msg = Message::new(MessageType::Unfreeze, session_name.as_bytes().to_vec());
    write_message(&mut stream, &msg)?;
    let resp = read_message(&mut stream)?;
    if resp.msg_type == MessageType::Error {
        let err = parse_exec_response(&resp.payload)
            .ok()
            .and_then(|r| r.error)
            .unwrap_or_else(|| String::from_utf8_lossy(&resp.payload).to_string());
        anyhow::bail!("{}", err);
    }
    Ok(())
}

#[allow(dead_code)]
pub fn attach_session(socket_path: &Path, session_name: &str) -> Result<i32> {
    let mut stream = UnixStream::connect(socket_path)
        .with_context(|| format!("Failed to connect to daemon at {:?}", socket_path))?;

    let msg = Message::new(MessageType::Attach, session_name.as_bytes().to_vec());
    write_message(&mut stream, &msg)?;

    let mut fds = Vec::new();
    let response = read_message_with_fds(&stream, &mut fds)?;

    if response.msg_type == MessageType::Error {
        close_fds(&fds);
        let err_msg = parse_exec_response(&response.payload)
            .ok()
            .and_then(|r| r.error)
            .unwrap_or_else(|| String::from_utf8_lossy(&response.payload).to_string());
        anyhow::bail!("{}", err_msg);
    }

    if response.msg_type == MessageType::ExecResponse {
        close_fds(&fds);
        let resp = parse_exec_response(&response.payload)?;
        println!("Session has exited with code {}", resp.exit_code);
        return Ok(resp.exit_code);
    }

    if response.msg_type != MessageType::Attach || fds.is_empty() {
        close_fds(&fds);
        anyhow::bail!("Invalid attach response from daemon");
    }

    let relay_fd = fds[0];
    if fds.len() > 1 {
        close_fds(&fds[1..]);
    }
    let relay_stream = unsafe { UnixStream::from_raw_fd(relay_fd) };

    let _raw_guard = super::pty::RawTerminalGuard::enter();

    let (code, _exited) = proxy_attached_session(&stream, &relay_stream)?;
    Ok(code)
}

#[allow(dead_code)]
fn proxy_attached_session(control: &UnixStream, relay: &UnixStream) -> Result<(i32, bool)> {
    let control_fd = control.as_raw_fd();
    let relay_fd = relay.as_raw_fd();
    let is_tty = std::io::IsTerminal::is_terminal(&std::io::stdin());

    let mut buf = [0u8; 4096];
    let mut last_ws: libc::winsize = unsafe { std::mem::zeroed() };

    let check_winsize = |ctrl: &UnixStream, lws: &mut libc::winsize| {
        if is_tty {
            let mut ws: libc::winsize = unsafe { std::mem::zeroed() };
            if unsafe { libc::ioctl(libc::STDIN_FILENO, libc::TIOCGWINSZ, &mut ws) } == 0
                && (ws.ws_row != lws.ws_row || ws.ws_col != lws.ws_col)
            {
                *lws = ws;
                let mut payload = Vec::with_capacity(4);
                payload.extend_from_slice(&ws.ws_row.to_le_bytes());
                payload.extend_from_slice(&ws.ws_col.to_le_bytes());
                let msg = Message::new(MessageType::Resize, payload);
                let _ = write_message(&mut (&*ctrl), &msg);
            }
        }
    };

    check_winsize(control, &mut last_ws);
    let _signal_relay = SignalRelay::install(control_fd);

    loop {
        check_winsize(control, &mut last_ws);

        let mut pfds = [
            libc::pollfd {
                fd: control_fd,
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: relay_fd,
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: libc::STDIN_FILENO,
                events: libc::POLLIN,
                revents: 0,
            },
        ];

        let ready = unsafe { libc::poll(pfds.as_mut_ptr(), 3, 100) };
        if ready < 0 {
            if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }

        if (pfds[0].revents & libc::POLLIN) != 0 {
            let mut fds = Vec::new();
            if let Ok(msg) = read_message_with_fds(control, &mut fds) {
                close_fds(&fds);
                if msg.msg_type == MessageType::ExecResponse {
                    if let Ok(resp) = parse_exec_response(&msg.payload) {
                        return Ok((resp.exit_code, true));
                    }
                }
            }
            break;
        }

        if (pfds[1].revents & libc::POLLIN) != 0 {
            match nix::unistd::read(
                unsafe { std::os::fd::BorrowedFd::borrow_raw(relay_fd) },
                &mut buf,
            ) {
                Ok(n) if n > 0 => {
                    let _ = std::io::stdout().write_all(&buf[..n]);
                    let _ = std::io::stdout().flush();
                }
                _ => break,
            }
        }

        if (pfds[2].revents & libc::POLLIN) != 0 {
            if let Ok(n) = nix::unistd::read(std::io::stdin(), &mut buf) {
                if n > 0 {
                    let _ = (&*relay).write_all(&buf[..n]);
                }
            }
        }

        if (pfds[0].revents | pfds[1].revents) & (libc::POLLHUP | libc::POLLERR) != 0 {
            break;
        }
    }

    Ok((0, false))
}

/// Validate command string for safety
/// Only allows alphanumeric, space, dash, underscore, dot, slash, colon
pub fn is_safe_command(cmd: &str) -> bool {
    if cmd.is_empty() {
        return false;
    }

    // Whitelist allowed characters
    cmd.chars().all(|c| {
        c.is_alphanumeric()
            || c == ' '
            || c == '-'
            || c == '_'
            || c == '.'
            || c == '/'
            || c == ':'
            || c == '+'
            || c == '='
    })
}

/// Set up Ctrl+C handler
fn ctrlc_handler<F>(f: F) -> Result<()>
where
    F: FnMut() + Send + 'static,
{
    ctrlc::set_handler(f).context("Failed to set Ctrl+C handler")
}

/// Detach the daemon from the session of the process that launched it.
///
/// `start_daemon_background` spawns the daemon with a plain `Command`, so it
/// inherits the launcher's session and process group: a `Ctrl+C` in the shell
/// that ran `phantom warm create` would signal the daemon and every warm child.
fn detach_daemon_session() {
    // SAFETY: setsid(2) takes no arguments.
    if unsafe { libc::setsid() } < 0 {
        let err = std::io::Error::last_os_error();
        // EPERM means the caller already leads a session: nothing to detach.
        if err.raw_os_error() != Some(libc::EPERM) {
            log::warn!("setsid() failed: {}", err);
        }
    }

    // A detached daemon has no controlling terminal, but an explicit SIGHUP
    // (supervisor restart, shell job cleanup) must not take it down.
    // SAFETY: signal(2) with SIG_IGN and a valid signal number.
    unsafe {
        libc::signal(libc::SIGHUP, libc::SIG_IGN);
    }

    // The launcher exits as soon as the socket is ready; clear any inherited
    // parent-death signal so that does not kill the daemon.
    // SAFETY: prctl with PR_SET_PDEATHSIG takes the signal number (0 = none).
    if unsafe { libc::prctl(PR_SET_PDEATHSIG, 0, 0, 0, 0) } != 0 {
        log::warn!(
            "PR_SET_PDEATHSIG(0) failed: {}",
            std::io::Error::last_os_error()
        );
    }
}

/// Start daemon in background
pub fn start_daemon_background(config: DaemonConfig) -> Result<u32> {
    use std::process::Stdio;

    let socket_path = config.socket_path.clone();
    let rootfs_path = config.rootfs_path.clone();

    // Fork the daemon process
    let mut cmd = Command::new(std::env::current_exe()?);
    cmd.arg("--internal-warm-daemon");
    cmd.arg("--socket");
    cmd.arg(&socket_path);
    cmd.arg("--rootfs");
    cmd.arg(&rootfs_path);
    cmd.arg("--profile");
    cmd.arg(&config.security_profile);
    cmd.arg("--image");
    cmd.arg(&config.image);
    cmd.arg("--max-sessions");
    cmd.arg(config.max_sessions.to_string());

    if let Some(ref profile) = config.hardware_profile {
        cmd.arg("--cpu-count");
        cmd.arg(profile.cpu_count.to_string());
        cmd.arg("--memory-mb");
        cmd.arg(profile.memory_mb.to_string());
    }

    cmd.stdin(Stdio::null());

    // Keep the daemon's output. A daemon that dies silently is undiagnosable,
    // and both the logger (stdout) and panic messages (stderr) would otherwise
    // disappear into /dev/null. Name the log after the image so `warm list` and
    // the log agree: the rootfs path ends in the image reference.
    let log_name = rootfs_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(&config.mother_name)
        .to_string();
    let log_path = crate::config::PhantomPaths::new()
        .logs()
        .join(format!("{}-daemon.log", log_name));
    let log_file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path);
    let (stdout, stderr) = match log_file {
        Ok(file) => {
            let stderr = file.try_clone().map(Stdio::from).unwrap_or(Stdio::null());
            (Stdio::from(file), stderr)
        }
        Err(_) => (Stdio::null(), Stdio::null()),
    };
    cmd.stdout(stdout);
    cmd.stderr(stderr);

    let mut child = cmd.spawn().context("Failed to spawn daemon")?;
    let pid = child.id();

    // Wait for socket to be ready
    for _ in 0..50 {
        std::thread::sleep(std::time::Duration::from_millis(20));

        // If the daemon exited early, reap it and report the failure instead of
        // waiting the full timeout and leaving a zombie behind.
        if let Ok(Some(status)) = child.try_wait() {
            anyhow::bail!("Daemon exited during startup with status: {}", status);
        }

        if socket_path.exists() {
            // A bare connect would leave the daemon reading an empty frame, so
            // probe with a real health handshake: ready means "answers", not
            // "listening".
            if ping_daemon(&socket_path).unwrap_or(false) {
                return Ok(pid);
            }
        }
    }

    // Startup timed out: do not leave an orphaned daemon or zombie process.
    let _ = child.kill();
    let _ = child.wait();

    anyhow::bail!("Daemon failed to start (socket not ready)");
}

/// Whether an error just means the client hung up (killed, terminal closed).
fn is_client_gone(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause.downcast_ref::<std::io::Error>().is_some_and(|io| {
            matches!(
                io.kind(),
                std::io::ErrorKind::BrokenPipe | std::io::ErrorKind::ConnectionReset
            )
        })
    })
}

/// Ping a running daemon via Unix socket to verify it is responsive
pub fn ping_daemon(socket_path: &Path) -> Result<bool> {
    let mut stream = match std::os::unix::net::UnixStream::connect(socket_path) {
        Ok(s) => s,
        Err(_) => return Ok(false),
    };

    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(1)))
        .ok();
    stream
        .set_write_timeout(Some(std::time::Duration::from_secs(1)))
        .ok();

    let msg = Message::new(MessageType::HealthCheck, vec![]);
    if write_message(&mut stream, &msg).is_err() {
        return Ok(false);
    }

    // read_message validates magic, version and the length bound, so a broken
    // or malicious peer cannot make us allocate an absurd buffer.
    match read_message(&mut stream) {
        Ok(response) => Ok(response.msg_type == MessageType::HealthResponse),
        Err(_) => Ok(false),
    }
}

/// Connect to running daemon and send exec request with auto-reconnect retries and timeouts
/// Socket the terminal-signal handler writes to. `-1` means "no warm run in
/// progress", in which case the handler does nothing.
static SIGNAL_SOCKET_FD: AtomicI32 = AtomicI32::new(-1);

/// Async-signal-safe relay: forward the signal number to the daemon as one byte.
///
/// A warm command runs in the mother's PID namespace, so the CLI cannot signal
/// it directly. The daemon polls this byte and asks the mother to deliver the
/// signal, which is the only process that can.
extern "C" fn relay_terminal_signal(signo: libc::c_int) {
    let fd = SIGNAL_SOCKET_FD.load(Ordering::Relaxed);
    if fd >= 0 {
        let byte = [signo as u8];
        // SAFETY: write(2) is async-signal-safe.
        unsafe {
            libc::write(fd, byte.as_ptr() as *const libc::c_void, 1);
        }
    }
}

/// Installs SIGINT/SIGTERM handlers for the lifetime of one warm request and
/// restores the previous dispositions on drop.
struct SignalRelay {
    fd: RawFd,
    previous_int: libc::sigaction,
    previous_term: libc::sigaction,
}

impl SignalRelay {
    fn install(fd: RawFd) -> Option<Self> {
        // Claim the global slot exclusively so concurrent or nested callers
        // cannot clobber an active relay's socket fd or signal dispositions.
        if SIGNAL_SOCKET_FD
            .compare_exchange(-1, fd, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return None;
        }

        // SAFETY: zeroed sigaction is a valid starting point; sigemptyset
        // initialises the mask and sa_sigaction holds a valid handler.
        unsafe {
            let mut action: libc::sigaction = std::mem::zeroed();
            action.sa_sigaction = relay_terminal_signal as *const () as usize;
            action.sa_flags = libc::SA_RESTART;
            libc::sigemptyset(&mut action.sa_mask);

            let mut previous_int: libc::sigaction = std::mem::zeroed();
            let mut previous_term: libc::sigaction = std::mem::zeroed();
            if libc::sigaction(libc::SIGINT, &action, &mut previous_int) != 0 {
                SIGNAL_SOCKET_FD.store(-1, Ordering::SeqCst);
                return None;
            }
            if libc::sigaction(libc::SIGTERM, &action, &mut previous_term) != 0 {
                libc::sigaction(libc::SIGINT, &previous_int, std::ptr::null_mut());
                SIGNAL_SOCKET_FD.store(-1, Ordering::SeqCst);
                return None;
            }

            Some(Self {
                fd,
                previous_int,
                previous_term,
            })
        }
    }
}

impl Drop for SignalRelay {
    fn drop(&mut self) {
        if SIGNAL_SOCKET_FD
            .compare_exchange(self.fd, -1, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
        {
            // SAFETY: restoring the dispositions captured at install time.
            unsafe {
                libc::sigaction(libc::SIGINT, &self.previous_int, std::ptr::null_mut());
                libc::sigaction(libc::SIGTERM, &self.previous_term, std::ptr::null_mut());
            }
        }
    }
}

pub fn exec_in_daemon(socket_path: &Path, request: &ExecRequest) -> Result<ExecResponse> {
    if request.session.is_some() {
        return exec_session_in_daemon(socket_path, request);
    }

    // Reject requests whose length-prefixed fields cannot be represented by the
    // wire format instead of silently truncating them with `as u16`/`as u8`.
    let payload = serialize_exec_request(request)?;

    // Interactive runs get a pty owned by this process. Passing the caller's
    // own terminal instead would hand the command a descriptor it cannot read
    // (it is in the mother's session), so shells would run without job control
    // and anything reading stdin would see EIO.
    let mut pty = super::pty::PtySession::open();

    let mut last_err = None;

    // Retry up to 3 times before failing back to cold execution
    for attempt in 1..=3 {
        let stream = match std::os::unix::net::UnixStream::connect(socket_path) {
            Ok(s) => s,
            Err(e) => {
                last_err = Some(anyhow::anyhow!(
                    "Failed to connect to daemon at {:?}: {}",
                    socket_path,
                    e
                ));
                std::thread::sleep(std::time::Duration::from_millis(50 * attempt as u64));
                continue;
            }
        };

        // Only the write side has a deadline: it guards a daemon that stopped
        // reading. The response must be allowed to take as long as the command
        // does — a fixed read deadline used to abort (and re-run) any command
        // that lived longer than 5 seconds.
        stream.set_read_timeout(None).ok();
        stream
            .set_write_timeout(Some(std::time::Duration::from_secs(5)))
            .ok();

        let mut stream = stream;

        // From here on, Ctrl+C is relayed to the command instead of killing the
        // CLI and leaving the command orphaned.
        let _signal_relay = SignalRelay::install(stream.as_raw_fd());

        // A previous attempt handed its pty to the daemon and closed the slave
        // here, so a retry needs a fresh one; the raw-mode terminal is kept.
        if let Some(session) = pty.as_mut() {
            if session.slave_fd() < 0 && !session.reopen() {
                pty = None;
            }
        }

        // Send request, handing the daemon our stdio so the command writes to
        // the caller's terminal instead of /dev/null (warm-exec-v2 D2). With a
        // pty, all three streams are the same slave; the client keeps only the
        // master.
        let msg = Message::new(MessageType::Exec, payload.clone());
        let stdio: Vec<RawFd> = match pty.as_ref() {
            Some(session) => vec![session.slave_fd(); 3],
            None => vec![libc::STDIN_FILENO, libc::STDOUT_FILENO, libc::STDERR_FILENO],
        };
        if let Err(e) = write_message_with_fds(&stream, &msg, &stdio) {
            // D4: never retry once we have attempted to send the Exec frame, to
            // avoid duplicate execution of non-idempotent commands.
            return Err(anyhow::anyhow!("Failed to send request to daemon: {}", e));
        }

        // The daemon holds its own copy now; the client's would keep the pty
        // from ever reporting EOF.
        if let Some(session) = pty.as_mut() {
            session.close_slave();
        }

        // Read the response, proxying the terminal while the command runs.
        // D4: the request has already been handed to the daemon; return read/proxy
        // failures directly instead of re-executing the command on a new connection.
        let response = match pty.as_mut() {
            Some(session) => session
                .proxy(&stream)
                .map_err(|e| anyhow::anyhow!("Failed to read response from daemon: {}", e))?,
            None => read_message(&mut stream)
                .map_err(|e| anyhow::anyhow!("Failed to read response from daemon: {}", e))?,
        };

        if !matches!(
            response.msg_type,
            MessageType::ExecResponse | MessageType::Error
        ) {
            return Err(anyhow::anyhow!(
                "Unexpected response type from daemon: {:?}",
                response.msg_type
            ));
        }

        return parse_exec_response(&response.payload);
    }

    Err(last_err
        .unwrap_or_else(|| anyhow::anyhow!("Failed to communicate with daemon after 3 attempts")))
}

/// Serialize an [`ExecRequest`] into the v1 payload used by both the client
/// and the daemon→mother channel.
///
/// Layout: [cmd_len:2][cmd][args_count:1][args...][env_count:1][env...]
/// [cwd_len:2][cwd][profile:1][cpu:4][mem:4]
fn serialize_exec_request(request: &ExecRequest) -> Result<Vec<u8>> {
    validate_exec_request(request)?;

    let mut payload = Vec::new();

    // Command
    payload.extend_from_slice(&(request.command.len() as u16).to_le_bytes());
    payload.extend_from_slice(request.command.as_bytes());

    // Args
    payload.push(request.args.len() as u8);
    for arg in &request.args {
        payload.extend_from_slice(&(arg.len() as u16).to_le_bytes());
        payload.extend_from_slice(arg.as_bytes());
    }

    // Env
    payload.push(request.env.len() as u8);
    for (key, val) in &request.env {
        payload.extend_from_slice(&(key.len() as u16).to_le_bytes());
        payload.extend_from_slice(key.as_bytes());
        payload.extend_from_slice(&(val.len() as u16).to_le_bytes());
        payload.extend_from_slice(val.as_bytes());
    }

    // Cwd
    let cwd_bytes = request.cwd.as_ref().map(|s| s.as_bytes()).unwrap_or(&[]);
    payload.extend_from_slice(&(cwd_bytes.len() as u16).to_le_bytes());
    payload.extend_from_slice(cwd_bytes);

    // Hardware profile
    if let Some(ref profile) = request.hardware_profile {
        payload.push(1);
        payload.extend_from_slice(&(profile.cpu_count as u32).to_le_bytes());
        payload.extend_from_slice(&(profile.memory_mb as u32).to_le_bytes());
    } else {
        payload.push(0);
        payload.extend_from_slice(&0u32.to_le_bytes());
        payload.extend_from_slice(&0u32.to_le_bytes());
    }

    // Session metadata
    if let Some(ref session) = request.session {
        payload.push(1);
        payload.extend_from_slice(&(session.len() as u16).to_le_bytes());
        payload.extend_from_slice(session.as_bytes());
    } else {
        payload.push(0);
    }
    if let Some(freeze_after) = request.freeze_after {
        payload.push(1);
        payload.extend_from_slice(&freeze_after.to_le_bytes());
    } else {
        payload.push(0);
    }
    payload.push(if request.detach { 1 } else { 0 });

    Ok(payload)
}

/// Validate that an exec request fits the wire format.
fn validate_exec_request(request: &ExecRequest) -> Result<()> {
    if request.command.len() > u16::MAX as usize {
        anyhow::bail!("Command too long: {} bytes", request.command.len());
    }
    if request.args.len() > u8::MAX as usize {
        anyhow::bail!("Too many arguments: {}", request.args.len());
    }
    for arg in &request.args {
        if arg.len() > u16::MAX as usize {
            anyhow::bail!("Argument too long: {} bytes", arg.len());
        }
    }
    if request.env.len() > u8::MAX as usize {
        anyhow::bail!("Too many environment variables: {}", request.env.len());
    }
    for (key, val) in &request.env {
        if key.len() > u16::MAX as usize || val.len() > u16::MAX as usize {
            anyhow::bail!("Environment entry too long: {}={}", key, val);
        }
    }
    if let Some(ref cwd) = request.cwd {
        if cwd.len() > u16::MAX as usize {
            anyhow::bail!("Working directory too long: {} bytes", cwd.len());
        }
    }
    if let Some(ref session) = request.session {
        if session.len() > u16::MAX as usize {
            anyhow::bail!("Session name too long: {} bytes", session.len());
        }
    }
    Ok(())
}

/// Encode an `ExecResponse` payload: [exit_code:4][pid:4][error_len:2][error]
fn encode_exec_response(response: &ExecResponse) -> Vec<u8> {
    encode_exec_response_with_id(response, None)
}

/// Encode an `ExecResponse` payload with an optional trailing 8-byte `req_id`
/// for internal daemon↔mother pipelined demultiplexing.
fn encode_exec_response_with_id(response: &ExecResponse, req_id: Option<u64>) -> Vec<u8> {
    let error_bytes = response.error.as_ref().map(|error| {
        let bytes = error.as_bytes();
        if bytes.len() > u16::MAX as usize {
            let mut end = u16::MAX as usize;
            while end > 0 && (bytes[end] & 0xC0) == 0x80 {
                end -= 1;
            }
            &bytes[..end]
        } else {
            bytes
        }
    });
    let extra = if req_id.is_some() { 8 } else { 0 };
    let mut payload = Vec::with_capacity(10 + error_bytes.map(|b| b.len()).unwrap_or(0) + extra);
    payload.extend_from_slice(&response.exit_code.to_le_bytes());
    payload.extend_from_slice(&response.pid.to_le_bytes());

    if let Some(bytes) = error_bytes {
        payload.extend_from_slice(&(bytes.len() as u16).to_le_bytes());
        payload.extend_from_slice(bytes);
    } else {
        payload.extend_from_slice(&0u16.to_le_bytes());
    }

    if let Some(id) = req_id {
        payload.extend_from_slice(&id.to_le_bytes());
    }

    payload
}

/// Write an `ExecResponse` frame with an optional `req_id` to the daemon↔mother channel.
fn write_exec_response_with_id<W: Write>(
    writer: &mut W,
    response: &ExecResponse,
    req_id: Option<u64>,
) -> Result<()> {
    let msg = Message::new(
        MessageType::ExecResponse,
        encode_exec_response_with_id(response, req_id),
    );
    write_message(writer, &msg)
}

/// Parse an `ExecResponse` payload: [exit_code:4][pid:4][error_len:2][error]
fn parse_exec_response(payload: &[u8]) -> Result<ExecResponse> {
    parse_exec_response_with_id(payload).map(|(resp, _)| resp)
}

/// Parse an `ExecResponse` payload and an optional trailing 8-byte `req_id`.
fn parse_exec_response_with_id(payload: &[u8]) -> Result<(ExecResponse, Option<u64>)> {
    let mut reader = PayloadReader::new(payload);

    let exit_code = reader.read_u32("exit code")? as i32;
    let pid = reader.read_u32("pid")?;
    let error_len = reader.read_u16("error length")? as usize;
    let error = if error_len > 0 {
        let bytes = reader.take(error_len, "error message")?;
        Some(String::from_utf8_lossy(bytes).to_string())
    } else {
        None
    };

    let req_id = if reader.data.len().saturating_sub(reader.offset) >= 8 {
        Some(reader.read_u64("req_id")?)
    } else {
        None
    };

    Ok((
        ExecResponse {
            exit_code,
            pid,
            error,
        },
        req_id,
    ))
}

/// Connect to running daemon and get metrics
pub fn get_metrics_from_daemon(socket_path: &Path) -> Result<MetricsResponse> {
    let mut stream = std::os::unix::net::UnixStream::connect(socket_path)
        .with_context(|| format!("Failed to connect to daemon at {:?}", socket_path))?;

    // Without timeouts a wedged daemon makes this call hang forever.
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .ok();
    stream
        .set_write_timeout(Some(std::time::Duration::from_secs(5)))
        .ok();

    // Send GetMetrics request (empty payload)
    let msg = Message::new(MessageType::GetMetrics, vec![]);
    write_message(&mut stream, &msg)?;

    // Read response
    let response = read_message(&mut stream).context("Failed to read metrics response")?;
    if response.msg_type != MessageType::MetricsResponse {
        anyhow::bail!(
            "Unexpected response type from daemon: {:?}",
            response.msg_type
        );
    }

    // Parse MetricsResponse: [uptime:8][total:8][failed:8][successful:8][avg_ms:8][children:4][cgroup:1][prometheus_len:2][prometheus]
    let mut reader = PayloadReader::new(&response.payload);

    let uptime_secs = reader.read_u64("uptime")?;
    let total_requests = reader.read_u64("total requests")?;
    let failed_requests = reader.read_u64("failed requests")?;
    let successful_requests = reader.read_u64("successful requests")?;
    let avg_response_time_ms = f64::from_bits(reader.read_u64("avg response time")?);
    let active_children = reader.read_u32("active children")? as usize;
    let cgroup_active = reader.read_u8("cgroup active")? != 0;
    let prometheus_len = reader.read_u16("prometheus length")? as usize;
    let prometheus_metrics =
        String::from_utf8_lossy(reader.take(prometheus_len, "prometheus metrics")?).to_string();

    Ok(MetricsResponse {
        uptime_secs,
        total_requests,
        failed_requests,
        successful_requests,
        avg_response_time_ms,
        active_children,
        cgroup_active,
        prometheus_metrics,
    })
}

/// Entry point for running as a warm daemon
/// Called when --internal-warm-daemon flag is detected in main()
///
/// `WarmDaemon::run` builds its own Tokio runtime and blocks on it, which
/// panics with "Cannot start a runtime from within a runtime" when called from
/// `#[tokio::main]`. Run it on a dedicated OS thread so it owns a fresh runtime.
pub fn run_daemon_mode(args: &[String]) -> anyhow::Result<()> {
    let args = args.to_vec();
    std::thread::Builder::new()
        .name("warm-daemon".to_string())
        .spawn(move || daemon_main(&args))
        .context("Failed to spawn warm daemon thread")?
        .join()
        .map_err(|_| anyhow::anyhow!("Warm daemon thread panicked"))?
}

fn daemon_main(args: &[String]) -> anyhow::Result<()> {
    use clap::Parser;

    #[derive(Parser)]
    struct DaemonArgs {
        #[arg(long, hide = true)]
        internal_warm_daemon: bool,

        #[arg(long)]
        socket: String,

        #[arg(long)]
        rootfs: String,

        #[arg(long, default_value = "1")]
        cpu_count: usize,

        #[arg(long, default_value = "512")]
        memory_mb: usize,

        /// Security profile the mother is sandboxed with (bound at startup).
        #[arg(long, default_value = "sandbox")]
        profile: String,

        /// Image reference the daemon is serving.
        #[arg(long, default_value = "")]
        image: String,

        /// Maximum concurrent sessions hosted on this daemon.
        #[arg(long, default_value_t = 16)]
        max_sessions: usize,
    }

    let args = DaemonArgs::parse_from(args);

    let derived_image = if !args.image.is_empty() {
        args.image
    } else {
        PathBuf::from(&args.rootfs)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(&args.profile)
            .to_string()
    };

    let config = DaemonConfig {
        socket_path: PathBuf::from(args.socket),
        rootfs_path: PathBuf::from(args.rootfs),
        hardware_profile: Some(HardwareProfile {
            cpu_affinity: None,
            numa_node: None,
            cpu_count: args.cpu_count,
            memory_mb: args.memory_mb,
        }),
        metrics_port: 9090,
        mother_name: args.profile.clone(),
        security_profile: args.profile,
        image: derived_image,
        max_sessions: args.max_sessions,
        layers_path: crate::config::PhantomPaths::new().layers(),
    };

    let mut daemon = WarmDaemon::new(config)?;
    daemon.run()?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_message_serialize_deserialize() {
        let msg = Message::new(MessageType::Exec, vec![1, 2, 3, 4]);
        let serialized = msg.serialize().unwrap();
        let deserialized = Message::deserialize(&serialized).unwrap();

        assert_eq!(msg.msg_type, deserialized.msg_type);
        assert_eq!(msg.payload, deserialized.payload);
    }

    #[test]
    fn test_is_safe_command() {
        assert!(is_safe_command("/bin/echo"));
        assert!(is_safe_command("ls -la"));
        assert!(is_safe_command("cat /etc/passwd"));
        assert!(!is_safe_command("ls; rm -rf /"));
        assert!(!is_safe_command("echo `whoami`"));
        assert!(!is_safe_command("cat $(cat /etc/shadow)"));
    }

    #[test]
    fn test_exec_request_parse() {
        let request = ExecRequest {
            command: "/bin/echo".to_string(),
            args: vec!["hello".to_string(), "world".to_string()],
            env: HashMap::new(),
            cwd: Some("/tmp".to_string()),
            hardware_profile: None,
            session: None,
            freeze_after: None,
            detach: false,
        };

        assert_eq!(request.command, "/bin/echo");
        assert_eq!(request.args.len(), 2);
    }

    #[test]
    fn test_ring_buffer_bounds_and_order() {
        let mut rb = RingBuffer::new(5);
        rb.push(b"hello");
        assert_eq!(rb.to_vec(), b"hello");

        rb.push(b"world");
        assert_eq!(rb.to_vec(), b"world");

        rb.push(b"!");
        assert_eq!(rb.to_vec(), b"orld!");
    }

    #[test]
    fn test_exec_request_session_serialization_roundtrip() {
        let request = ExecRequest {
            command: "/bin/sh".to_string(),
            args: vec!["-c".to_string(), "echo test".to_string()],
            env: HashMap::from([("FOO".to_string(), "BAR".to_string())]),
            cwd: Some("/root".to_string()),
            hardware_profile: None,
            session: Some("test-session-123".to_string()),
            freeze_after: Some(120),
            detach: true,
        };

        let serialized = serialize_exec_request(&request).expect("serialize failed");
        let parsed = parse_exec_request(&serialized).expect("parse failed");

        assert_eq!(parsed.command, request.command);
        assert_eq!(parsed.args, request.args);
        assert_eq!(parsed.env, request.env);
        assert_eq!(parsed.cwd, request.cwd);
        assert_eq!(parsed.session, Some("test-session-123".to_string()));
        assert_eq!(parsed.freeze_after, Some(120));
        assert!(parsed.detach);
    }
}
