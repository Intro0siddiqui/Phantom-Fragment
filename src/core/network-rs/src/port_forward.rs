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

    pub async fn wait_and_shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        for task in self.tasks.iter() {
            task.abort();
        }
        // Tasks are aborted on drop; drain without propagating JoinError.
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

/// Binds all listeners up front (so port-in-use errors fail fast) and spawns
/// async TCP/UDP forwarding tasks toward `guest_ip`.
pub async fn start_forwards(
    specs: &[PortForwardSpec],
    guest_ip: IpAddr,
    udp_idle_ttl: Duration,
) -> anyhow::Result<PortForwardHandle> {
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let mut tasks = Vec::with_capacity(specs.len());

    for spec in specs {
        let target = spec.guest_addr(guest_ip);
        match spec.protocol {
            Protocol::Tcp => {
                let listener = TcpListener::bind(spec.host_addr()).await?;
                let mut rx = shutdown_rx.clone();
                tasks.push(tokio::spawn(async move {
                    run_tcp_proxy(listener, target, &mut rx).await;
                }));
            }
            Protocol::Udp => {
                let socket = Arc::new(UdpSocket::bind(spec.host_addr()).await?);
                let mut rx = shutdown_rx.clone();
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

        tokio::spawn(async move {
            let _permit = permit;
            match TcpStream::connect(target).await {
                Ok(mut outbound) => {
                    if let Err(e) = inbound.set_nodelay(true) {
                        log::debug!("set_nodelay on inbound {peer} failed: {e}");
                    }
                    if let Err(e) = outbound.set_nodelay(true) {
                        log::debug!("set_nodelay on outbound {target} failed: {e}");
                    }
                    if let Err(e) = copy_bidirectional(&mut inbound, &mut outbound).await {
                        log::debug!("TCP proxy {peer} <-> {target} closed: {e}");
                    }
                }
                Err(e) => {
                    log::debug!("TCP proxy connect to {target} failed: {e}");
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
}
