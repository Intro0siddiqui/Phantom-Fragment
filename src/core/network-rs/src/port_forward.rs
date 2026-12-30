#![deny(unsafe_code)]

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;
use thiserror::Error;
use tokio::io::copy_bidirectional;
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::Instant;

/// Default idle TTL for UDP client-to-upstream relay sockets.
pub const DEFAULT_UDP_IDLE_TTL: Duration = Duration::from_secs(60);
/// Default sweep interval for expired UDP relay entries.
const UDP_SWEEP_INTERVAL: Duration = Duration::from_secs(15);
const UDP_BUF_SIZE: usize = 65_535;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Tcp,
    Udp,
}

impl std::fmt::Display for Protocol {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Protocol::Tcp => f.write_str("tcp"),
            Protocol::Udp => f.write_str("udp"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub struct PortForwardSpec {
    pub host_ip: IpAddr,
    pub host_port: u16,
    pub guest_port: u16,
    pub protocol: Protocol,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ParsePortSpecError {
    #[error("empty port forward specification")]
    Empty,
    #[error("port forward specification contains NUL byte")]
    ContainsNul,
    #[error("invalid protocol '{0}' (expected 'tcp' or 'udp')")]
    InvalidProtocol(String),
    #[error("invalid host IP '{0}': {1}")]
    InvalidHostIp(String, String),
    #[error("invalid port '{0}': must be 1..=65535")]
    InvalidPort(String),
    #[error(
        "expected 'host_port:guest_port[/tcp|/udp]' or 'host_ip:host_port:guest_port[/tcp|/udp]', got '{0}'"
    )]
    InvalidFormat(String),
    #[error(
        "duplicate or conflicting host binding {host_ip}:{host_port}/{protocol} (conflicts with {conflicts_with}:{host_port}/{protocol})"
    )]
    DuplicateBinding {
        host_ip: IpAddr,
        conflicts_with: IpAddr,
        host_port: u16,
        protocol: Protocol,
    },
}

impl PortForwardSpec {
    pub fn host_addr(&self) -> SocketAddr {
        SocketAddr::new(self.host_ip, self.host_port)
    }

    pub fn guest_addr(&self, guest_ip: IpAddr) -> SocketAddr {
        SocketAddr::new(guest_ip, self.guest_port)
    }
}

impl FromStr for PortForwardSpec {
    type Err = ParsePortSpecError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        if raw.contains('\0') {
            return Err(ParsePortSpecError::ContainsNul);
        }
        let s = raw.trim();
        if s.is_empty() {
            return Err(ParsePortSpecError::Empty);
        }

        let (addr_part, protocol) = match s.rsplit_once('/') {
            Some((rest, proto)) => {
                let p = match proto.to_ascii_lowercase().as_str() {
                    "tcp" => Protocol::Tcp,
                    "udp" => Protocol::Udp,
                    other => return Err(ParsePortSpecError::InvalidProtocol(other.to_string())),
                };
                (rest, p)
            }
            None => (s, Protocol::Tcp),
        };

        // Handle bracketed IPv6: "[::1]:8080:80"
        let (host_ip, host_port_s, guest_port_s) =
            if let Some(after_bracket) = addr_part.strip_prefix('[') {
                let (ip_s, rest) = after_bracket
                    .split_once("]:")
                    .ok_or_else(|| ParsePortSpecError::InvalidFormat(raw.to_string()))?;
                let (hp, gp) = rest
                    .split_once(':')
                    .ok_or_else(|| ParsePortSpecError::InvalidFormat(raw.to_string()))?;
                if gp.contains(':') {
                    return Err(ParsePortSpecError::InvalidFormat(raw.to_string()));
                }
                let ip: IpAddr = ip_s.parse().map_err(|e: std::net::AddrParseError| {
                    ParsePortSpecError::InvalidHostIp(ip_s.to_string(), e.to_string())
                })?;
                (ip, hp, gp)
            } else {
                let mut parts = addr_part.splitn(3, ':');
                match (parts.next(), parts.next(), parts.next()) {
                    (Some(hp), Some(gp), None) => (IpAddr::V4(Ipv4Addr::LOCALHOST), hp, gp),
                    (Some(ip_s), Some(hp), Some(gp)) if !gp.contains(':') => {
                        let ip: IpAddr = ip_s.parse().map_err(|e: std::net::AddrParseError| {
                            ParsePortSpecError::InvalidHostIp(ip_s.to_string(), e.to_string())
                        })?;
                        (ip, hp, gp)
                    }
                    _ => return Err(ParsePortSpecError::InvalidFormat(raw.to_string())),
                }
            };

        let parse_port = |p: &str| -> Result<u16, ParsePortSpecError> {
            let port: u16 = p
                .parse()
                .map_err(|_| ParsePortSpecError::InvalidPort(p.to_string()))?;
            if port == 0 {
                return Err(ParsePortSpecError::InvalidPort(p.to_string()));
            }
            Ok(port)
        };

        Ok(Self {
            host_ip,
            host_port: parse_port(host_port_s)?,
            guest_port: parse_port(guest_port_s)?,
            protocol,
        })
    }
}

fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 => v4,
    }
}

fn ips_conflict(a: IpAddr, b: IpAddr) -> bool {
    let a = normalize_ip(a);
    let b = normalize_ip(b);
    if a == b {
        return true;
    }
    match (a, b) {
        (IpAddr::V4(va), IpAddr::V4(vb)) => va.is_unspecified() || vb.is_unspecified(),
        (IpAddr::V6(va), IpAddr::V6(vb)) => va.is_unspecified() || vb.is_unspecified(),
        // Linux defaults to IPV6_V6ONLY=0, so `::` binds both IPv6 and IPv4.
        (IpAddr::V4(_), IpAddr::V6(vb)) => vb.is_unspecified(),
        (IpAddr::V6(va), IpAddr::V4(_)) => va.is_unspecified(),
    }
}

/// Validates a slice of deserialized [`PortForwardSpec`] entries (e.g., from
/// `PHANTOM_PORTS` JSON payloads on the daemon side).
///
/// Rejects:
/// - `host_port == 0` or `guest_port == 0`
/// - Exact duplicate `(host_ip, host_port, protocol)` bindings (including
///   IPv4-mapped IPv6 addresses such as `::ffff:127.0.0.1` vs `127.0.0.1`)
/// - Wildcard collisions on the same `(host_port, protocol)`:
///   `0.0.0.0` vs any IPv4 address, and dual-stack `::` vs any IPv6 or IPv4
///   address (since Linux defaults to `IPV6_V6ONLY=0`).
///
/// Bindings on different protocols (TCP vs UDP) or non-wildcard different IP
/// families (e.g., `127.0.0.1` vs `::1`) on the same port are permitted.
pub fn validate_port_specs(specs: &[PortForwardSpec]) -> Result<(), ParsePortSpecError> {
    let mut seen: HashMap<(u16, Protocol), Vec<IpAddr>> = HashMap::new();
    for spec in specs {
        if spec.host_port == 0 {
            return Err(ParsePortSpecError::InvalidPort("0".to_string()));
        }
        if spec.guest_port == 0 {
            return Err(ParsePortSpecError::InvalidPort("0".to_string()));
        }
        let ips = seen.entry((spec.host_port, spec.protocol)).or_default();
        if let Some(&existing) = ips.iter().find(|&&ip| ips_conflict(ip, spec.host_ip)) {
            return Err(ParsePortSpecError::DuplicateBinding {
                host_ip: spec.host_ip,
                conflicts_with: existing,
                host_port: spec.host_port,
                protocol: spec.protocol,
            });
        }
        ips.push(spec.host_ip);
    }
    Ok(())
}

/// Parses and validates a list of raw port-forward specification strings.
///
/// Rejects empty strings, strings containing NUL bytes, port `0`, malformed
/// specs, unknown protocols, exact duplicate `(host_ip, host_port, protocol)`
/// bindings (including IPv4-mapped IPv6 equivalents), and wildcard collisions
/// (`0.0.0.0` vs any IPv4 or dual-stack `::` vs any IPv6/IPv4 on the same port
/// and protocol).
pub fn parse_port_specs(raw: &[String]) -> Result<Vec<PortForwardSpec>, ParsePortSpecError> {
    let mut specs = Vec::with_capacity(raw.len());
    for entry in raw {
        specs.push(entry.parse::<PortForwardSpec>()?);
    }
    validate_port_specs(&specs)?;
    Ok(specs)
}

/// Handle controlling one or more running port forward proxies.
/// Dropping or calling `shutdown()` stops all listeners cleanly.
pub struct PortForwardHandle {
    shutdown_tx: watch::Sender<bool>,
    tasks: Vec<JoinHandle<()>>,
}

impl PortForwardHandle {
    pub fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        for task in &self.tasks {
            task.abort();
        }
    }

    pub async fn wait_and_shutdown(mut self) {
        let _ = self.shutdown_tx.send(true);
        for task in &self.tasks {
            task.abort();
        }
        for task in self.tasks.drain(..) {
            let _ = task.await;
        }
    }
}

impl Drop for PortForwardHandle {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        for task in &self.tasks {
            task.abort();
        }
    }
}

/// Lifecycle manager for a validated batch of port-forward proxies targeting a
/// single upstream [`IpAddr`].
///
/// All listeners are bound up front before returning; if any spec fails
/// validation or any bind fails, previously bound listeners are cleanly torn
/// down on error. Calling [`Self::shutdown`], [`Self::wait_and_shutdown`], or
/// dropping the group stops all forwarding tasks and releases all listeners.
pub struct PortForwardGroup {
    specs: Vec<PortForwardSpec>,
    handle: Option<PortForwardHandle>,
}

impl PortForwardGroup {
    /// Validates and starts forwarding all `specs` toward `upstream_ip` using
    /// [`DEFAULT_UDP_IDLE_TTL`].
    pub async fn start(specs: &[PortForwardSpec], upstream_ip: IpAddr) -> anyhow::Result<Self> {
        Self::start_with_ttl(specs, upstream_ip, DEFAULT_UDP_IDLE_TTL).await
    }

    /// Validates and starts forwarding all `specs` toward `upstream_ip` with an
    /// explicit UDP relay idle TTL.
    pub async fn start_with_ttl(
        specs: &[PortForwardSpec],
        upstream_ip: IpAddr,
        udp_idle_ttl: Duration,
    ) -> anyhow::Result<Self> {
        validate_port_specs(specs)?;
        let handle = start_forwards(specs, upstream_ip, udp_idle_ttl).await?;
        Ok(Self {
            specs: specs.to_vec(),
            handle: Some(handle),
        })
    }

    pub fn specs(&self) -> &[PortForwardSpec] {
        &self.specs
    }

    pub fn len(&self) -> usize {
        self.specs.len()
    }

    pub fn is_empty(&self) -> bool {
        self.specs.is_empty()
    }

    pub fn shutdown(mut self) {
        if let Some(handle) = self.handle.take() {
            handle.shutdown();
        }
    }

    pub async fn wait_and_shutdown(mut self) {
        if let Some(handle) = self.handle.take() {
            handle.wait_and_shutdown().await;
        }
    }
}

impl Drop for PortForwardGroup {
    fn drop(&mut self) {
        if let Some(handle) = self.handle.take() {
            handle.shutdown();
        }
    }
}

/// Binds all listeners up front (so port-in-use errors fail fast) and spawns
/// async TCP/UDP forwarding tasks toward `guest_ip`.
pub async fn start_forwards(
    specs: &[PortForwardSpec],
    guest_ip: IpAddr,
    udp_idle_ttl: Duration,
) -> anyhow::Result<PortForwardHandle> {
    enum BoundSocket {
        Tcp(TcpListener, SocketAddr),
        Udp(Arc<UdpSocket>, SocketAddr),
    }

    let mut bound = Vec::with_capacity(specs.len());
    for spec in specs {
        let target = spec.guest_addr(guest_ip);
        match spec.protocol {
            Protocol::Tcp => {
                let listener = TcpListener::bind(spec.host_addr()).await?;
                bound.push(BoundSocket::Tcp(listener, target));
            }
            Protocol::Udp => {
                let socket = Arc::new(UdpSocket::bind(spec.host_addr()).await?);
                bound.push(BoundSocket::Udp(socket, target));
            }
        }
    }

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let mut tasks = Vec::with_capacity(bound.len());

    for entry in bound {
        let mut rx = shutdown_rx.clone();
        match entry {
            BoundSocket::Tcp(listener, target) => {
                tasks.push(tokio::spawn(async move {
                    run_tcp_proxy(listener, target, &mut rx).await;
                }));
            }
            BoundSocket::Udp(socket, target) => {
                tasks.push(tokio::spawn(async move {
                    run_udp_proxy(socket, target, udp_idle_ttl, &mut rx).await;
                }));
            }
        }
    }

    Ok(PortForwardHandle { shutdown_tx, tasks })
}

/// Hard cap on concurrent proxied TCP connections per forwarded port to prevent
/// unbounded task and file-descriptor exhaustion.
const MAX_TCP_CONNS: usize = 1024;
/// Upper bound for establishing an upstream TCP connection in the proxy task.
const TCP_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Backoff duration after transient `accept()` / `recv_from()` errors (e.g. EMFILE/ENFILE)
/// to prevent spinning at 100% CPU.
const IO_ERROR_BACKOFF: Duration = Duration::from_millis(50);

async fn run_tcp_proxy(
    listener: TcpListener,
    target: SocketAddr,
    shutdown: &mut watch::Receiver<bool>,
) {
    let conn_limit = Arc::new(tokio::sync::Semaphore::new(MAX_TCP_CONNS));
    loop {
        let permit = tokio::select! {
            res = Arc::clone(&conn_limit).acquire_owned() => match res {
                Ok(p) => p,
                Err(_) => return,
            },
            _ = shutdown.changed() => return,
        };

        let (mut inbound, peer) = tokio::select! {
            res = listener.accept() => match res {
                Ok(pair) => pair,
                Err(e) => {
                    log::warn!("TCP proxy accept error on {target}: {e}");
                    drop(permit);
                    tokio::select! {
                        _ = tokio::time::sleep(IO_ERROR_BACKOFF) => {},
                        _ = shutdown.changed() => return,
                    }
                    continue;
                }
            },
            _ = shutdown.changed() => return,
        };

        let mut conn_shutdown = shutdown.clone();
        tokio::spawn(async move {
            let _permit = permit;
            if *conn_shutdown.borrow() {
                return;
            }
            let mut outbound = tokio::select! {
                res = tokio::time::timeout(TCP_CONNECT_TIMEOUT, TcpStream::connect(target)) => {
                    match res {
                        Ok(Ok(stream)) => stream,
                        Ok(Err(e)) => {
                            log::debug!("TCP proxy connect to {target} failed: {e}");
                            return;
                        }
                        Err(_) => {
                            log::debug!("TCP proxy connect to {target} timed out after {TCP_CONNECT_TIMEOUT:?}");
                            return;
                        }
                    }
                }
                _ = conn_shutdown.changed() => return,
            };
            if let Err(e) = inbound.set_nodelay(true) {
                log::debug!("set_nodelay on inbound {peer} failed: {e}");
            }
            if let Err(e) = outbound.set_nodelay(true) {
                log::debug!("set_nodelay on outbound {target} failed: {e}");
            }
            tokio::select! {
                res = copy_bidirectional(&mut inbound, &mut outbound) => {
                    if let Err(e) = res {
                        log::debug!("TCP proxy {peer} <-> {target} closed: {e}");
                    }
                }
                _ = conn_shutdown.changed() => {
                    log::debug!("TCP proxy {peer} <-> {target} aborted on shutdown");
                }
            }
        });
    }
}

/// Hard cap on tracked UDP client endpoints per forwarded port to prevent
/// unbounded socket/task/buffer allocation from spoofed source addresses.
const MAX_UDP_PEERS: usize = 1024;

struct UdpPeerEntry {
    upstream: Arc<UdpSocket>,
    last_seen: Instant,
    task: JoinHandle<()>,
}

fn evict_udp_peers_if_full(
    peers: &mut HashMap<SocketAddr, UdpPeerEntry>,
    now: Instant,
    idle_ttl: Duration,
    max_peers: usize,
) {
    if peers.len() < max_peers {
        return;
    }
    peers.retain(|_, entry| {
        let alive = now.duration_since(entry.last_seen) < idle_ttl;
        if !alive {
            entry.task.abort();
        }
        alive
    });
    while peers.len() >= max_peers {
        let Some(oldest_addr) = peers
            .iter()
            .min_by_key(|(_, entry)| entry.last_seen)
            .map(|(addr, _)| *addr)
        else {
            break;
        };
        if let Some(evicted) = peers.remove(&oldest_addr) {
            evicted.task.abort();
        }
    }
}

async fn run_udp_proxy(
    listener: Arc<UdpSocket>,
    target: SocketAddr,
    idle_ttl: Duration,
    shutdown: &mut watch::Receiver<bool>,
) {
    let mut peers: HashMap<SocketAddr, UdpPeerEntry> = HashMap::new();
    let mut buf = vec![0u8; UDP_BUF_SIZE];
    let mut sweep =
        tokio::time::interval(UDP_SWEEP_INTERVAL.min(idle_ttl.max(Duration::from_secs(1))));
    sweep.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            res = listener.recv_from(&mut buf) => {
                let (n, client_addr) = match res {
                    Ok(v) => v,
                    Err(e) => {
                        log::warn!("UDP proxy recv_from error: {e}");
                        tokio::select! {
                            _ = tokio::time::sleep(IO_ERROR_BACKOFF) => {},
                            _ = shutdown.changed() => {
                                for (_, entry) in peers.drain() {
                                    entry.task.abort();
                                }
                                return;
                            }
                        }
                        continue;
                    }
                };
                let now = Instant::now();
                let entry = if let Some(existing) = peers.get_mut(&client_addr) {
                    existing.last_seen = now;
                    existing
                } else {
                    evict_udp_peers_if_full(&mut peers, now, idle_ttl, MAX_UDP_PEERS);
                    let bind_addr: SocketAddr = if target.is_ipv6() {
                        SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED), 0)
                    } else {
                        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
                    };
                    let upstream = match UdpSocket::bind(bind_addr).await {
                        Ok(s) => Arc::new(s),
                        Err(e) => {
                            log::warn!("UDP proxy upstream bind failed: {e}");
                            continue;
                        }
                    };
                    if let Err(e) = upstream.connect(target).await {
                        log::warn!("UDP proxy upstream connect to {target} failed: {e}");
                        continue;
                    }
                    let u_rx = Arc::clone(&upstream);
                    let l_tx = Arc::clone(&listener);
                    let task = tokio::spawn(async move {
                        let mut rbuf = vec![0u8; UDP_BUF_SIZE];
                        while let Ok(rn) = u_rx.recv(&mut rbuf).await {
                            if let Err(e) = l_tx.send_to(&rbuf[..rn], client_addr).await {
                                log::debug!("UDP proxy send_to {client_addr} failed: {e}");
                                break;
                            }
                        }
                    });
                    peers.entry(client_addr).or_insert(UdpPeerEntry {
                        upstream,
                        last_seen: now,
                        task,
                    })
                };
                if let Err(e) = entry.upstream.send(&buf[..n]).await {
                    log::debug!("UDP proxy upstream send failed: {e}");
                }
            }
            _ = sweep.tick() => {
                let now = Instant::now();
                peers.retain(|_, entry| {
                    let alive = now.duration_since(entry.last_seen) < idle_ttl;
                    if !alive {
                        entry.task.abort();
                    }
                    alive
                });
            }
            _ = shutdown.changed() => {
                for (_, entry) in peers.drain() {
                    entry.task.abort();
                }
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_port_forward_specs() {
        let s: PortForwardSpec = "8080:80".parse().unwrap();
        assert_eq!(s.host_ip, IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert_eq!(s.host_port, 8080);
        assert_eq!(s.guest_port, 80);
        assert_eq!(s.protocol, Protocol::Tcp);

        let s: PortForwardSpec = "0.0.0.0:5353:53/udp".parse().unwrap();
        assert_eq!(s.host_ip, IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        assert_eq!(s.host_port, 5353);
        assert_eq!(s.guest_port, 53);
        assert_eq!(s.protocol, Protocol::Udp);

        let s: PortForwardSpec = "[::1]:9090:90/TCP".parse().unwrap();
        assert_eq!(s.host_ip, IpAddr::V6(std::net::Ipv6Addr::LOCALHOST));
        assert_eq!(s.host_port, 9090);
        assert_eq!(s.guest_port, 90);
        assert_eq!(s.protocol, Protocol::Tcp);

        assert!("0:80".parse::<PortForwardSpec>().is_err());
        assert!("80:0".parse::<PortForwardSpec>().is_err());
        assert!("80:80/sctp".parse::<PortForwardSpec>().is_err());
        assert!("".parse::<PortForwardSpec>().is_err());
    }

    #[test]
    fn live_tcp_and_udp_proxy_roundtrip() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            // TCP echo backend
            let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let backend_port = backend.local_addr().unwrap().port();
            tokio::spawn(async move {
                let (mut s, _) = backend.accept().await.unwrap();
                let (mut r, mut w) = s.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });

            // UDP echo backend
            let udp_backend = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let udp_backend_port = udp_backend.local_addr().unwrap().port();
            tokio::spawn(async move {
                let mut buf = [0u8; 64];
                if let Ok((n, from)) = udp_backend.recv_from(&mut buf).await {
                    let _ = udp_backend.send_to(&buf[..n], from).await;
                }
            });

            // Pick free proxy ports
            let tcp_proxy_port = TcpListener::bind("127.0.0.1:0")
                .await
                .unwrap()
                .local_addr()
                .unwrap()
                .port();
            let udp_proxy_port = UdpSocket::bind("127.0.0.1:0")
                .await
                .unwrap()
                .local_addr()
                .unwrap()
                .port();

            let specs = vec![
                PortForwardSpec {
                    host_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
                    host_port: tcp_proxy_port,
                    guest_port: backend_port,
                    protocol: Protocol::Tcp,
                },
                PortForwardSpec {
                    host_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
                    host_port: udp_proxy_port,
                    guest_port: udp_backend_port,
                    protocol: Protocol::Udp,
                },
            ];

            let handle = start_forwards(
                &specs,
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                Duration::from_secs(5),
            )
            .await
            .unwrap();

            // TCP roundtrip
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let mut client = TcpStream::connect(("127.0.0.1", tcp_proxy_port))
                .await
                .unwrap();
            client.write_all(b"phantom-tcp").await.unwrap();
            let mut out = [0u8; 11];
            client.read_exact(&mut out).await.unwrap();
            assert_eq!(&out, b"phantom-tcp");

            // UDP roundtrip
            let ucli = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            ucli.send_to(b"phantom-udp", ("127.0.0.1", udp_proxy_port))
                .await
                .unwrap();
            let mut ubuf = [0u8; 32];
            let (n, _) = tokio::time::timeout(Duration::from_secs(2), ucli.recv_from(&mut ubuf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&ubuf[..n], b"phantom-udp");

            handle.shutdown();
        });
    }

    #[test]
    fn parse_port_specs_rejects_empty_nul_zero_and_invalid() {
        let cases = [
            "",
            "   ",
            "8080:80\0",
            "\08080:80",
            "0:80",
            "80:0",
            "70000:80",
            "80:70000",
            "8080:80/icmp",
            "not-a-spec",
            "999.0.0.1:8080:80",
            "[::1:8080:80",
        ];
        for bad in cases {
            let err = parse_port_specs(&[bad.to_string()]).unwrap_err();
            assert!(
                !err.to_string().is_empty(),
                "expected non-empty error for {bad:?}"
            );
        }
        assert_eq!(
            parse_port_specs(&["8080:80\0".to_string()]).unwrap_err(),
            ParsePortSpecError::ContainsNul
        );
        assert_eq!(
            parse_port_specs(&["".to_string()]).unwrap_err(),
            ParsePortSpecError::Empty
        );
        assert!(matches!(
            parse_port_specs(&["0:80".to_string()]).unwrap_err(),
            ParsePortSpecError::InvalidPort(_)
        ));
    }

    #[test]
    fn parse_port_specs_rejects_duplicates_and_wildcard_collisions() {
        // Exact duplicate (default localhost TCP)
        let err = parse_port_specs(&["8080:80".to_string(), "127.0.0.1:8080:81".to_string()])
            .unwrap_err();
        assert!(matches!(
            err,
            ParsePortSpecError::DuplicateBinding {
                host_port: 8080,
                protocol: Protocol::Tcp,
                ..
            }
        ));

        // IPv4 wildcard 0.0.0.0 vs specific IPv4
        let err = parse_port_specs(&[
            "0.0.0.0:8080:80".to_string(),
            "127.0.0.1:8080:81".to_string(),
        ])
        .unwrap_err();
        assert!(matches!(
            err,
            ParsePortSpecError::DuplicateBinding {
                host_port: 8080,
                protocol: Protocol::Tcp,
                ..
            }
        ));

        // Specific IPv4 vs IPv4 wildcard 0.0.0.0 (reversed order)
        let err = parse_port_specs(&[
            "127.0.0.1:8080:80".to_string(),
            "0.0.0.0:8080:81".to_string(),
        ])
        .unwrap_err();
        assert!(matches!(
            err,
            ParsePortSpecError::DuplicateBinding {
                host_port: 8080,
                protocol: Protocol::Tcp,
                ..
            }
        ));

        // IPv6 wildcard :: vs specific IPv6
        let err = parse_port_specs(&[
            "[::]:9090:90/udp".to_string(),
            "[::1]:9090:91/udp".to_string(),
        ])
        .unwrap_err();
        assert!(matches!(
            err,
            ParsePortSpecError::DuplicateBinding {
                host_port: 9090,
                protocol: Protocol::Udp,
                ..
            }
        ));

        // Exact IPv6 duplicate
        let err = parse_port_specs(&[
            "[::1]:9090:90/tcp".to_string(),
            "[::1]:9090:91/tcp".to_string(),
        ])
        .unwrap_err();
        assert!(matches!(
            err,
            ParsePortSpecError::DuplicateBinding {
                host_port: 9090,
                protocol: Protocol::Tcp,
                ..
            }
        ));

        // Dual-stack wildcard collision (0.0.0.0 vs [::])
        let err = parse_port_specs(&[
            "0.0.0.0:9091:90/tcp".to_string(),
            "[::]:9091:91/tcp".to_string(),
        ])
        .unwrap_err();
        assert!(matches!(
            err,
            ParsePortSpecError::DuplicateBinding {
                host_port: 9091,
                protocol: Protocol::Tcp,
                ..
            }
        ));

        // Dual-stack wildcard collision ([::] vs 0.0.0.0, reversed)
        let err = parse_port_specs(&[
            "[::]:9091:90/tcp".to_string(),
            "0.0.0.0:9091:91/tcp".to_string(),
        ])
        .unwrap_err();
        assert!(matches!(
            err,
            ParsePortSpecError::DuplicateBinding {
                host_port: 9091,
                protocol: Protocol::Tcp,
                ..
            }
        ));

        // Dual-stack wildcard collision ([::] vs 127.0.0.1)
        let err = parse_port_specs(&[
            "[::]:9092:90/tcp".to_string(),
            "127.0.0.1:9092:91/tcp".to_string(),
        ])
        .unwrap_err();
        assert!(matches!(
            err,
            ParsePortSpecError::DuplicateBinding {
                host_port: 9092,
                protocol: Protocol::Tcp,
                ..
            }
        ));

        // Dual-stack wildcard collision (127.0.0.1 vs [::], reversed)
        let err = parse_port_specs(&[
            "127.0.0.1:9092:90/tcp".to_string(),
            "[::]:9092:91/tcp".to_string(),
        ])
        .unwrap_err();
        assert!(matches!(
            err,
            ParsePortSpecError::DuplicateBinding {
                host_port: 9092,
                protocol: Protocol::Tcp,
                ..
            }
        ));

        // IPv4-mapped IPv6 address vs IPv4
        let err = parse_port_specs(&[
            "[::ffff:127.0.0.1]:9093:90/tcp".to_string(),
            "127.0.0.1:9093:91/tcp".to_string(),
        ])
        .unwrap_err();
        assert!(matches!(
            err,
            ParsePortSpecError::DuplicateBinding {
                host_port: 9093,
                protocol: Protocol::Tcp,
                ..
            }
        ));

        // IPv4-mapped IPv6 wildcard vs IPv4
        let err = parse_port_specs(&[
            "[::ffff:0.0.0.0]:9094:90/udp".to_string(),
            "127.0.0.1:9094:91/udp".to_string(),
        ])
        .unwrap_err();
        assert!(matches!(
            err,
            ParsePortSpecError::DuplicateBinding {
                host_port: 9094,
                protocol: Protocol::Udp,
                ..
            }
        ));

        // IPv4-mapped IPv6 vs dual-stack [::]
        let err = parse_port_specs(&[
            "[::ffff:127.0.0.1]:9095:90/tcp".to_string(),
            "[::]:9095:91/tcp".to_string(),
        ])
        .unwrap_err();
        assert!(matches!(
            err,
            ParsePortSpecError::DuplicateBinding {
                host_port: 9095,
                protocol: Protocol::Tcp,
                ..
            }
        ));
    }

    #[test]
    fn parse_port_specs_allows_distinct_protocols_ips_and_families() {
        let specs = parse_port_specs(&[
            "127.0.0.1:8080:80/tcp".to_string(),
            "127.0.0.1:8080:80/udp".to_string(),
            "127.0.0.2:8080:80/tcp".to_string(),
            "[::1]:8080:80/tcp".to_string(),
            "[::ffff:127.0.0.3]:8080:80/tcp".to_string(),
        ])
        .unwrap();
        assert_eq!(specs.len(), 5);
    }

    #[test]
    fn validate_port_specs_daemon_side_revalidation() {
        let zero_host = vec![PortForwardSpec {
            host_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            host_port: 0,
            guest_port: 80,
            protocol: Protocol::Tcp,
        }];
        assert_eq!(
            validate_port_specs(&zero_host).unwrap_err(),
            ParsePortSpecError::InvalidPort("0".to_string())
        );

        let zero_guest = vec![PortForwardSpec {
            host_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            host_port: 8080,
            guest_port: 0,
            protocol: Protocol::Tcp,
        }];
        assert_eq!(
            validate_port_specs(&zero_guest).unwrap_err(),
            ParsePortSpecError::InvalidPort("0".to_string())
        );

        let duplicate = vec![
            PortForwardSpec {
                host_ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                host_port: 5353,
                guest_port: 53,
                protocol: Protocol::Udp,
            },
            PortForwardSpec {
                host_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
                host_port: 5353,
                guest_port: 5354,
                protocol: Protocol::Udp,
            },
        ];
        assert!(matches!(
            validate_port_specs(&duplicate).unwrap_err(),
            ParsePortSpecError::DuplicateBinding {
                host_port: 5353,
                protocol: Protocol::Udp,
                ..
            }
        ));

        let valid = vec![
            PortForwardSpec {
                host_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
                host_port: 8080,
                guest_port: 80,
                protocol: Protocol::Tcp,
            },
            PortForwardSpec {
                host_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
                host_port: 8080,
                guest_port: 80,
                protocol: Protocol::Udp,
            },
        ];
        assert!(validate_port_specs(&valid).is_ok());
        assert!(validate_port_specs(&[]).is_ok());
    }

    #[test]
    fn port_forward_group_live_tcp_and_clean_shutdown() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            // Ephemeral upstream TCP echo server on 127.0.0.1:0
            let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let upstream_port = upstream.local_addr().unwrap().port();
            tokio::spawn(async move {
                let (mut s, _) = upstream.accept().await.unwrap();
                let (mut r, mut w) = s.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });

            // Pick a free local proxy port
            let proxy_port = TcpListener::bind("127.0.0.1:0")
                .await
                .unwrap()
                .local_addr()
                .unwrap()
                .port();

            let specs =
                parse_port_specs(&[format!("127.0.0.1:{proxy_port}:{upstream_port}/tcp")]).unwrap();

            let group = PortForwardGroup::start(&specs, IpAddr::V4(Ipv4Addr::LOCALHOST))
                .await
                .unwrap();
            assert_eq!(group.len(), 1);
            assert!(!group.is_empty());
            assert_eq!(group.specs(), specs.as_slice());

            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let mut client = TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap();
            client.write_all(b"group-ping").await.unwrap();
            let mut reply = [0u8; 10];
            client.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply, b"group-ping");
            drop(client);

            group.wait_and_shutdown().await;

            // Listener must be released and rebindable immediately after shutdown.
            let rebound = TcpListener::bind(("127.0.0.1", proxy_port)).await;
            assert!(
                rebound.is_ok(),
                "expected proxy port {proxy_port} to be released after wait_and_shutdown"
            );
        });
    }

    #[test]
    fn port_forward_group_rejects_invalid_specs_before_bind() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let bad = vec![PortForwardSpec {
                host_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
                host_port: 0,
                guest_port: 80,
                protocol: Protocol::Tcp,
            }];
            assert!(
                PortForwardGroup::start(&bad, IpAddr::V4(Ipv4Addr::LOCALHOST))
                    .await
                    .is_err()
            );
        });
    }
}
