#![deny(unsafe_code)]
//! Zero-dependency RFC 1035 UDP DNS responder for container stacks.

use anyhow::Result;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, RwLock};
use tokio::net::UdpSocket;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

/// DNS header length in bytes per RFC 1035.
const DNS_HEADER_LEN: usize = 12;
/// Maximum wire-format length of a DNS domain name per RFC 1035.
const MAX_QNAME_LEN: usize = 255;
/// Maximum UDP packet buffer size for incoming DNS queries.
const MAX_UDP_PACKET_LEN: usize = 512;
/// Default TTL (in seconds) for synthesized A/AAAA responses.
pub const DEFAULT_DNS_TTL_SECS: u32 = 30;

const QTYPE_A: u16 = 1;
const QTYPE_AAAA: u16 = 28;
const QCLASS_IN: u16 = 1;

const FLAG_QR: u16 = 1 << 15;
const FLAG_AA: u16 = 1 << 10;
const FLAG_RD: u16 = 1 << 8;
const FLAG_OPCODE_MASK: u16 = 0x7800;

const RCODE_NOERROR: u16 = 0;
const RCODE_NXDOMAIN: u16 = 3;
const RCODE_NOTIMP: u16 = 4;

/// Parsed single-question DNS query view.
struct ParsedQuery<'a> {
    id: u16,
    flags: u16,
    qname: String,
    qtype: u16,
    qclass: u16,
    question_slice: &'a [u8],
}

/// Zero-dependency RFC 1035 UDP DNS responder backed by an in-memory record map.
#[derive(Debug, Clone)]
pub struct StackDnsServer {
    domain: String,
    records: Arc<RwLock<HashMap<String, IpAddr>>>,
}

impl StackDnsServer {
    /// Creates a new responder for the given optional stack domain suffix.
    pub fn new(domain: String) -> Self {
        Self {
            domain: normalize_domain(&domain),
            records: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    /// Registers or updates a service hostname mapping.
    pub fn register(&self, name: &str, ip: IpAddr) {
        let key = normalize_query_name(name, &self.domain);
        if key.is_empty() {
            return;
        }
        if let Ok(mut guard) = self.records.write() {
            guard.insert(key, ip);
        }
    }

    /// Removes a service hostname mapping.
    pub fn unregister(&self, name: &str) {
        let key = normalize_query_name(name, &self.domain);
        if let Ok(mut guard) = self.records.write() {
            guard.remove(&key);
        }
    }

    /// Handles a raw DNS query packet and returns an encoded response packet if
    /// the packet is a valid RFC 1035 query.
    pub fn handle_query(&self, packet: &[u8]) -> Option<Vec<u8>> {
        let query = parse_query(packet)?;
        let key = normalize_query_name(&query.qname, &self.domain);

        let record = if query.qclass == QCLASS_IN {
            self.records
                .read()
                .ok()
                .and_then(|guard| guard.get(&key).copied())
        } else {
            None
        };

        let mut resp = Vec::with_capacity(packet.len() + 32);
        let base_flags =
            FLAG_QR | FLAG_AA | (query.flags & FLAG_OPCODE_MASK) | (query.flags & FLAG_RD);

        let (rcode, ancount, answer_rdata) = if (query.flags & FLAG_OPCODE_MASK) != 0 {
            // Non-QUERY opcode: NOTIMP with empty answer section.
            (RCODE_NOTIMP, 0u16, None)
        } else if query.qclass != QCLASS_IN {
            // Non-IN class query: NOERROR empty.
            (RCODE_NOERROR, 0u16, None)
        } else {
            match (record, query.qtype) {
                (Some(IpAddr::V4(v4)), QTYPE_A) => {
                    (RCODE_NOERROR, 1u16, Some((QTYPE_A, v4.octets().to_vec())))
                }
                (Some(IpAddr::V6(v6)), QTYPE_AAAA) => (
                    RCODE_NOERROR,
                    1u16,
                    Some((QTYPE_AAAA, v6.octets().to_vec())),
                ),
                // Name exists with a different IP family or non-address query type: NOERROR empty.
                (Some(_), _) => (RCODE_NOERROR, 0u16, None),
                // Name not found: NXDOMAIN.
                (None, _) => (RCODE_NXDOMAIN, 0u16, None),
            }
        };

        resp.extend_from_slice(&query.id.to_be_bytes());
        resp.extend_from_slice(&(base_flags | rcode).to_be_bytes());
        resp.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
        resp.extend_from_slice(&ancount.to_be_bytes()); // ANCOUNT
        resp.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
        resp.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
        resp.extend_from_slice(query.question_slice);

        if let Some((rtype, rdata)) = answer_rdata {
            // Compression pointer to QNAME at offset 12 (0xC00C).
            resp.extend_from_slice(&0xC00Cu16.to_be_bytes());
            resp.extend_from_slice(&rtype.to_be_bytes());
            resp.extend_from_slice(&QCLASS_IN.to_be_bytes());
            resp.extend_from_slice(&DEFAULT_DNS_TTL_SECS.to_be_bytes());
            resp.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
            resp.extend_from_slice(&rdata);
        }

        Some(resp)
    }

    /// Runs the UDP responder loop until `shutdown_rx` fires.
    pub async fn serve(self, socket: UdpSocket, mut shutdown_rx: oneshot::Receiver<()>) {
        let mut buf = [0u8; MAX_UDP_PACKET_LEN];
        loop {
            tokio::select! {
                _ = &mut shutdown_rx => {
                    break;
                }
                recv = socket.recv_from(&mut buf) => {
                    match recv {
                        Ok((len, peer)) => {
                            if let Some(resp) = self.handle_query(&buf[..len])
                                && let Err(err) = socket.send_to(&resp, peer).await
                            {
                                log::debug!("stack DNS send_to({peer}) failed: {err}");
                            }
                        }
                        Err(err) => {
                            log::debug!("stack DNS recv_from failed: {err}");
                            if err.raw_os_error() == Some(9) {
                                // EBADF: socket is closed/invalid, stop spinning.
                                break;
                            }
                            tokio::select! {
                                _ = &mut shutdown_rx => break,
                                _ = tokio::time::sleep(std::time::Duration::from_millis(50)) => {}
                            }
                        }
                    }
                }
            }
        }
    }
}

/// Handle to a running [`StackDnsServer`] background task.
pub struct StackDnsHandle {
    local_addr: SocketAddr,
    server: StackDnsServer,
    shutdown_tx: Option<oneshot::Sender<()>>,
    task: Option<JoinHandle<()>>,
}

impl StackDnsHandle {
    /// Binds a UDP socket on `bind_addr` and starts the RFC 1035 responder task.
    pub async fn start(bind_addr: SocketAddr, domain: String) -> Result<Self> {
        let socket = UdpSocket::bind(bind_addr).await?;
        let local_addr = socket.local_addr()?;
        let server = StackDnsServer::new(domain);
        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let task = tokio::spawn(server.clone().serve(socket, shutdown_rx));

        Ok(Self {
            local_addr,
            server,
            shutdown_tx: Some(shutdown_tx),
            task: Some(task),
        })
    }

    /// Returns the bound local socket address.
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Registers or updates a DNS record for `name`.
    pub fn register(&self, name: &str, ip: IpAddr) {
        self.server.register(name, ip);
    }

    /// Unregisters a DNS record for `name`.
    pub fn unregister(&self, name: &str) {
        self.server.unregister(name);
    }

    /// Signals the DNS responder to stop and waits for the task to finish.
    pub async fn wait_and_shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }
}

impl Drop for StackDnsHandle {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

fn parse_query(packet: &[u8]) -> Option<ParsedQuery<'_>> {
    if packet.len() < DNS_HEADER_LEN {
        return None;
    }

    let id = u16::from_be_bytes([packet[0], packet[1]]);
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]);

    // Ignore responses and queries that do not contain exactly one question.
    if (flags & FLAG_QR) != 0 || qdcount != 1 {
        return None;
    }

    let mut offset = DNS_HEADER_LEN;
    let mut wire_len = 0usize;
    let mut labels = Vec::new();

    loop {
        let len_byte = *packet.get(offset)?;
        offset += 1;
        wire_len += 1;

        if wire_len > MAX_QNAME_LEN {
            return None;
        }

        if len_byte == 0 {
            break;
        }

        // Reject compression pointers / reserved label bits in query QNAME.
        if (len_byte & 0xC0) != 0 || len_byte > 63 {
            return None;
        }

        let label_len = usize::from(len_byte);
        let label_end = offset.checked_add(label_len)?;
        wire_len = wire_len.checked_add(label_len)?;
        if wire_len > MAX_QNAME_LEN || label_end > packet.len() {
            return None;
        }

        let label_str = std::str::from_utf8(&packet[offset..label_end]).ok()?;
        labels.push(label_str);
        offset = label_end;
    }

    let question_end = offset.checked_add(4)?;
    if question_end > packet.len() {
        return None;
    }

    let qtype = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
    let qclass = u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]);

    Some(ParsedQuery {
        id,
        flags,
        qname: labels.join("."),
        qtype,
        qclass,
        question_slice: &packet[DNS_HEADER_LEN..question_end],
    })
}

fn normalize_domain(domain: &str) -> String {
    domain.trim().trim_matches('.').to_ascii_lowercase()
}

fn normalize_query_name(name: &str, domain: &str) -> String {
    let trimmed = name.trim().trim_end_matches('.').to_ascii_lowercase();
    if domain.is_empty() {
        return trimmed;
    }
    if let Some(stripped) = trimmed
        .strip_suffix(domain)
        .and_then(|prefix| prefix.strip_suffix('.'))
        && !stripped.is_empty()
    {
        return stripped.to_string();
    }
    trimmed
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::time::Duration;

    fn build_query(id: u16, rd: bool, name: &str, qtype: u16, qclass: u16) -> Vec<u8> {
        let mut pkt = Vec::new();
        pkt.extend_from_slice(&id.to_be_bytes());
        let flags = if rd { FLAG_RD } else { 0 };
        pkt.extend_from_slice(&flags.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
        pkt.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT
        pkt.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
        pkt.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT

        for label in name.trim_matches('.').split('.') {
            if label.is_empty() {
                continue;
            }
            pkt.push(label.len() as u8);
            pkt.extend_from_slice(label.as_bytes());
        }
        pkt.push(0);
        pkt.extend_from_slice(&qtype.to_be_bytes());
        pkt.extend_from_slice(&qclass.to_be_bytes());
        pkt
    }

    async fn send_udp_query(server_addr: SocketAddr, query: &[u8]) -> Vec<u8> {
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.send_to(query, server_addr).await.unwrap();
        let mut buf = [0u8; 512];
        let (len, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buf))
            .await
            .expect("DNS response timed out")
            .unwrap();
        buf[..len].to_vec()
    }

    fn parse_header(resp: &[u8]) -> (u16, u16, u16, u16) {
        assert!(resp.len() >= DNS_HEADER_LEN);
        let id = u16::from_be_bytes([resp[0], resp[1]]);
        let flags = u16::from_be_bytes([resp[2], resp[3]]);
        let qdcount = u16::from_be_bytes([resp[4], resp[5]]);
        let ancount = u16::from_be_bytes([resp[6], resp[7]]);
        (id, flags, qdcount, ancount)
    }

    #[tokio::test]
    async fn live_udp_a_and_aaaa_queries_with_domain_suffix() {
        let handle = StackDnsHandle::start("127.0.0.1:0".parse().unwrap(), "phantom.local".into())
            .await
            .unwrap();
        let addr = handle.local_addr();

        handle.register("web", IpAddr::V4(Ipv4Addr::new(10, 89, 0, 2)));
        handle.register(
            "api.phantom.local",
            IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 10)),
        );

        // A query with domain suffix
        let q_a = build_query(0x1234, true, "WEB.phantom.local.", QTYPE_A, QCLASS_IN);
        let r_a = send_udp_query(addr, &q_a).await;
        let (id, flags, qd, an) = parse_header(&r_a);
        assert_eq!(id, 0x1234);
        assert_eq!(flags & FLAG_QR, FLAG_QR);
        assert_eq!(flags & FLAG_AA, FLAG_AA);
        assert_eq!(flags & FLAG_RD, FLAG_RD);
        assert_eq!(flags & 0x000F, RCODE_NOERROR);
        assert_eq!(qd, 1);
        assert_eq!(an, 1);
        assert_eq!(&r_a[r_a.len() - 4..], &[10, 89, 0, 2]);
        // TTL is bytes [-10..-6]
        assert_eq!(
            u32::from_be_bytes([
                r_a[r_a.len() - 10],
                r_a[r_a.len() - 9],
                r_a[r_a.len() - 8],
                r_a[r_a.len() - 7],
            ]),
            DEFAULT_DNS_TTL_SECS
        );

        // AAAA query using bare name registered with suffix
        let q_aaaa = build_query(0x5678, false, "api", QTYPE_AAAA, QCLASS_IN);
        let r_aaaa = send_udp_query(addr, &q_aaaa).await;
        let (id, flags, qd, an) = parse_header(&r_aaaa);
        assert_eq!(id, 0x5678);
        assert_eq!(flags & FLAG_RD, 0);
        assert_eq!(flags & 0x000F, RCODE_NOERROR);
        assert_eq!(qd, 1);
        assert_eq!(an, 1);
        let expected_v6 = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 10).octets();
        assert_eq!(&r_aaaa[r_aaaa.len() - 16..], &expected_v6);

        // Wrong family: AAAA query for IPv4-only record -> NOERROR empty answer
        let q_wrong = build_query(0x9ABC, true, "web.phantom.local", QTYPE_AAAA, QCLASS_IN);
        let r_wrong = send_udp_query(addr, &q_wrong).await;
        let (id, flags, qd, an) = parse_header(&r_wrong);
        assert_eq!(id, 0x9ABC);
        assert_eq!(flags & 0x000F, RCODE_NOERROR);
        assert_eq!(qd, 1);
        assert_eq!(an, 0);

        // Unknown host -> NXDOMAIN
        let q_missing = build_query(0xBEEF, true, "unknown.phantom.local", QTYPE_A, QCLASS_IN);
        let r_missing = send_udp_query(addr, &q_missing).await;
        let (id, flags, qd, an) = parse_header(&r_missing);
        assert_eq!(id, 0xBEEF);
        assert_eq!(flags & 0x000F, RCODE_NXDOMAIN);
        assert_eq!(qd, 1);
        assert_eq!(an, 0);

        // Unregister removes record -> NXDOMAIN
        handle.unregister("web");
        let q_gone = build_query(0xCAFE, true, "web.phantom.local", QTYPE_A, QCLASS_IN);
        let r_gone = send_udp_query(addr, &q_gone).await;
        let (_, flags, _, an) = parse_header(&r_gone);
        assert_eq!(flags & 0x000F, RCODE_NXDOMAIN);
        assert_eq!(an, 0);

        handle.wait_and_shutdown().await;
    }

    #[test]
    fn malformed_and_truncated_packets_do_not_panic() {
        let server = StackDnsServer::new("phantom.local".into());
        server.register("web", IpAddr::V4(Ipv4Addr::new(10, 89, 0, 2)));

        // Too short header
        assert!(server.handle_query(&[]).is_none());
        assert!(server.handle_query(&[0; 11]).is_none());

        // Response packet (QR=1) ignored
        let mut resp_flag = build_query(1, true, "web", QTYPE_A, QCLASS_IN);
        resp_flag[2] |= 0x80;
        assert!(server.handle_query(&resp_flag).is_none());

        // QDCOUNT = 0
        let mut no_q = [0u8; 12];
        no_q[0] = 0xAA;
        assert!(server.handle_query(&no_q).is_none());

        // Truncated QNAME label
        let mut trunc_label = vec![0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        trunc_label.extend_from_slice(&[10, b'a', b'b']);
        assert!(server.handle_query(&trunc_label).is_none());

        // Compression pointer rejected in QNAME
        let mut ptr = vec![0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        ptr.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1]);
        assert!(server.handle_query(&ptr).is_none());

        // Missing QTYPE/QCLASS bytes
        let mut missing_tail = vec![0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        missing_tail.extend_from_slice(&[3, b'w', b'e', b'b', 0, 0, 1]);
        assert!(server.handle_query(&missing_tail).is_none());

        // Overlong QNAME (>255 wire bytes)
        let mut overlong = vec![0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        for _ in 0..5 {
            overlong.push(60);
            overlong.extend_from_slice(&[b'a'; 60]);
        }
        overlong.push(0);
        overlong.extend_from_slice(&[0, 1, 0, 1]);
        assert!(server.handle_query(&overlong).is_none());

        // QDCOUNT > 1 rejected
        let mut multi_q = build_query(0x2222, true, "web", QTYPE_A, QCLASS_IN);
        multi_q[4] = 0;
        multi_q[5] = 2;
        assert!(server.handle_query(&multi_q).is_none());

        // Non-zero opcode returns NOTIMP (RCODE=4) with ANCOUNT=0
        let mut bad_op = build_query(0x3333, true, "web", QTYPE_A, QCLASS_IN);
        bad_op[2] |= 0x08; // OPCODE = 1 (IQUERY)
        let resp = server.handle_query(&bad_op).expect("expected NOTIMP reply");
        let (id, flags, qd, an) = parse_header(&resp);
        assert_eq!(id, 0x3333);
        assert_eq!(flags & FLAG_QR, FLAG_QR);
        assert_eq!(flags & FLAG_OPCODE_MASK, 0x0800);
        assert_eq!(flags & 0x000F, RCODE_NOTIMP);
        assert_eq!(qd, 1);
        assert_eq!(an, 0);
    }
}
