//! Wire protocol, message framing, FD passing, and request/response codecs.

use super::*;

/// Magic number for protocol validation
pub(super) const PROTOCOL_MAGIC: u32 = 0x50484E54; // "PHNT"
/// Protocol version
pub const PROTOCOL_VERSION: u8 = 2;

/// Size of the fixed message header: [magic:4][version:1][type:1][length:4]
pub(super) const HEADER_SIZE: usize = 10;

/// Reserved environment variable that carries the security-profile name.
///
/// `ExecRequest` has no profile field and the v1 wire format must not change,
/// so the client piggybacks the name on the existing env map. The daemon reads
/// it, strips it from the child environment and resolves it through
/// `crate::config`. This is a temporary v1-compatible carrier; `ExecV2` gets a
/// real field (see `docs/architecture/components/warm-exec-v2.md`).
pub const PROFILE_ENV: &str = "PHANTOM_PROFILE";

/// Reserved environment variable that carries the session restart policy
/// (`no`, `on-failure`, or `always`) over the v1 wire format. Stripped before
/// spawning the child process.
pub const RESTART_POLICY_ENV: &str = "PHANTOM_RESTART_POLICY";

/// Reserved environment variable that carries an optional JSON-serialized
/// `HealthcheckConfig` over the v1 wire format. Stripped before spawning
/// the child process.
pub const HEALTHCHECK_ENV: &str = "PHANTOM_HEALTHCHECK";

/// Reserved environment variable that carries JSON-serialized session
/// `Vec<VolumeMount>` over the v1 wire format. Stripped before child exec.
pub const VOLUMES_ENV: &str = "PHANTOM_VOLUMES";

/// Reserved environment variable that carries JSON-serialized validated
/// capability names (`Vec<String>`) over the v1 wire format. Re-validated by
/// the daemon and stripped before child exec.
pub const CAP_ADD_ENV: &str = "PHANTOM_CAP_ADD";
/// Reserved wire-carrier env key for session/service port forwards.
pub const PORTS_ENV: &str = "PHANTOM_PORTS";
/// Reserved wire-carrier env key for whether the session requested a TTY.
pub const TTY_ENV: &str = "PHANTOM_TTY";
/// Reserved wire-carrier env key for target image name on the unified supervisor.
pub const IMAGE_ENV: &str = "PHANTOM_IMAGE";
/// Reserved wire-carrier env key for target rootfs path on the unified supervisor.
pub const ROOTFS_ENV: &str = "PHANTOM_ROOTFS";

/// Marker prefix for a pool/profile mismatch in an error response.
///
/// The client must treat this as fatal instead of falling back to cold: a
/// mismatch means the caller explicitly asked for a profile the pool was not
/// built with, and running the command through another engine would silently
/// answer a different question. The marker keeps the v1 payload unchanged.
pub const PROFILE_MISMATCH_MARKER: &str = "warm profile mismatch:";

/// Marker prefix when all single-use warm mothers are checked out or replenishing.
/// Clients treat this as a clean cold-fallback trigger (not a fatal error).
pub const POOL_BUSY_MARKER: &str = "warm pool busy:";

/// Upper bound for a single message payload.
///
/// The length field is attacker-controlled, so it must never be trusted when
/// allocating a buffer. 1 MiB is far above anything the warm daemon needs
/// (exec requests are a few KiB at most) while keeping a malformed or
/// malicious peer from forcing a multi-gigabyte allocation.
pub(super) const MAX_MESSAGE_SIZE: usize = 1024 * 1024;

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
    SessionExec = 0x10,
    PoolEnsure = 0x11,
    PoolRemove = 0x12,
    PoolList = 0x13,
    PoolListResponse = 0x14,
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
            0x10 => MessageType::SessionExec,
            0x11 => MessageType::PoolEnsure,
            0x12 => MessageType::PoolRemove,
            0x13 => MessageType::PoolList,
            0x14 => MessageType::PoolListResponse,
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

    use nix::sys::socket::{ControlMessage, MsgFlags, sendmsg};
    use std::io::IoSlice;

    while sent < data.len() {
        let iov = [IoSlice::new(&data[sent..])];
        let cmsgs: [ControlMessage<'_>; 1];
        let cmsg_slice: &[ControlMessage<'_>] = if !fds.is_empty() && sent == 0 {
            cmsgs = [ControlMessage::ScmRights(fds)];
            &cmsgs
        } else {
            &[]
        };
        match sendmsg::<()>(
            stream.as_raw_fd(),
            &iov,
            cmsg_slice,
            MsgFlags::empty(),
            None,
        ) {
            Ok(n) => sent += n,
            Err(nix::errno::Errno::EINTR) => continue,
            Err(e) => return Err(std::io::Error::from(e)).context("Failed to send message"),
        }
    }

    Ok(())
}

/// Read a framed message and collect any descriptors sent with it.
///
/// Descriptors are received with `MSG_CMSG_CLOEXEC`, so an exec in this process
/// can never inherit them by accident. The caller owns the returned fds and must
/// close them.
pub fn read_message_with_fds(stream: &UnixStream, fds: &mut Vec<RawFd>) -> Result<Message> {
    use nix::sys::socket::{ControlMessageOwned, MsgFlags, recvmsg};
    use std::io::IoSliceMut;

    let mut header = [0u8; HEADER_SIZE];
    let mut control = nix::cmsg_space!([RawFd; MAX_FDS_PER_MESSAGE]);
    let mut iov = [IoSliceMut::new(&mut header)];

    // MSG_WAITALL blocks until the full header arrives, so a short read here is
    // a real framing error rather than a partial one.
    let flags = MsgFlags::MSG_WAITALL | MsgFlags::MSG_CMSG_CLOEXEC;
    let msg = loop {
        match recvmsg::<()>(stream.as_raw_fd(), &mut iov, Some(&mut control), flags) {
            Ok(m) => break m,
            Err(nix::errno::Errno::EINTR) => continue,
            Err(e) => return Err(std::io::Error::from(e)).context("Failed to read message header"),
        }
    };
    let n = msg.bytes;
    let fds_start = fds.len();
    if let Ok(cmsgs) = msg.cmsgs() {
        for cmsg in cmsgs {
            if let ControlMessageOwned::ScmRights(received) = cmsg {
                fds.extend(received);
            }
        }
    }

    if n < HEADER_SIZE {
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
    if length > 0
        && let Err(e) = (&*stream).read_exact(&mut payload)
    {
        close_fds(&fds.split_off(fds_start));
        return Err(e).context("Failed to read message payload");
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
pub(super) struct PayloadReader<'a> {
    data: &'a [u8],
    offset: usize,
}

impl<'a> PayloadReader<'a> {
    pub(super) fn new(data: &'a [u8]) -> Self {
        Self { data, offset: 0 }
    }

    pub(super) fn take(&mut self, len: usize, what: &str) -> Result<&'a [u8]> {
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

    pub(super) fn read_u8(&mut self, what: &str) -> Result<u8> {
        Ok(self.take(1, what)?[0])
    }

    pub(super) fn read_u16(&mut self, what: &str) -> Result<u16> {
        let bytes = self.take(2, what)?;
        Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
    }

    pub(super) fn read_u32(&mut self, what: &str) -> Result<u32> {
        let bytes = self.take(4, what)?;
        Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    pub(super) fn read_u64(&mut self, what: &str) -> Result<u64> {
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
pub(super) fn parse_exec_request_with_id(payload: &[u8]) -> Result<(ExecRequest, Option<u64>)> {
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
pub(super) fn parse_exec_request(payload: &[u8]) -> Result<ExecRequest> {
    parse_exec_request_with_id(payload).map(|(req, _)| req)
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

/// Serialize an [`ExecRequest`] into the v1 payload used by both the client
/// and the daemon→mother channel.
///
/// Layout: [cmd_len:2][cmd][args_count:1][args...][env_count:1][env...]
/// [cwd_len:2][cwd][profile:1][cpu:4][mem:4]
pub(super) fn serialize_exec_request(request: &ExecRequest) -> Result<Vec<u8>> {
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
pub(super) fn validate_exec_request(request: &ExecRequest) -> Result<()> {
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
    if let Some(ref cwd) = request.cwd
        && cwd.len() > u16::MAX as usize
    {
        anyhow::bail!("Working directory too long: {} bytes", cwd.len());
    }
    if let Some(ref session) = request.session
        && session.len() > u16::MAX as usize
    {
        anyhow::bail!("Session name too long: {} bytes", session.len());
    }
    Ok(())
}

/// Encode an `ExecResponse` payload: [exit_code:4][pid:4][error_len:2][error]
pub(super) fn encode_exec_response(response: &ExecResponse) -> Vec<u8> {
    encode_exec_response_with_id(response, None)
}

/// Encode an `ExecResponse` payload with an optional trailing 8-byte `req_id`
/// for internal daemon↔mother pipelined demultiplexing.
pub(super) fn encode_exec_response_with_id(
    response: &ExecResponse,
    req_id: Option<u64>,
) -> Vec<u8> {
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
pub(super) fn write_exec_response_with_id<W: Write>(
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
pub(super) fn parse_exec_response(payload: &[u8]) -> Result<ExecResponse> {
    parse_exec_response_with_id(payload).map(|(resp, _)| resp)
}

/// Parse an `ExecResponse` payload and an optional trailing 8-byte `req_id`.
pub(super) fn parse_exec_response_with_id(payload: &[u8]) -> Result<(ExecResponse, Option<u64>)> {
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

/// Request payload for `MessageType::PoolEnsure` (JSON-encoded).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct PoolEnsureRequest {
    pub image: String,
    pub rootfs_path: PathBuf,
    pub security_profile: String,
    pub size: usize,
}

/// Request payload for `MessageType::PoolRemove` (JSON-encoded).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct PoolRemoveRequest {
    pub image: String,
    #[serde(default)]
    pub security_profile: Option<String>,
}

/// Status entry returned by `MessageType::PoolListResponse` (JSON-encoded `Vec<PoolStatusEntry>`).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct PoolStatusEntry {
    pub image: String,
    pub security_profile: String,
    pub target_size: usize,
    pub ready: usize,
    pub in_flight: usize,
}
