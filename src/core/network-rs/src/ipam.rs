#![deny(unsafe_code)]
//! Deterministic IPv4 subnet IPAM allocator for container stacks.

use anyhow::{Result, bail};
use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

/// Default IPv4 network address for a container stack subnet.
pub const DEFAULT_SUBNET_NETWORK: Ipv4Addr = Ipv4Addr::new(10, 89, 0, 0);
/// Default CIDR prefix length for a container stack subnet.
pub const DEFAULT_SUBNET_PREFIX_LEN: u8 = 24;
/// Minimum supported IPv4 prefix length.
pub const MIN_PREFIX_LEN: u8 = 16;
/// Maximum supported IPv4 prefix length.
pub const MAX_PREFIX_LEN: u8 = 30;

/// Stateful IPv4 subnet address allocator that reserves network, `.1` gateway,
/// and broadcast addresses.
#[derive(Debug, Clone)]
pub struct SubnetAllocator {
    network: Ipv4Addr,
    prefix_len: u8,
    gateway: Ipv4Addr,
    broadcast_u32: u32,
    network_u32: u32,
    by_name: BTreeMap<String, Ipv4Addr>,
    allocated: BTreeSet<u32>,
}

impl SubnetAllocator {
    /// Creates a new subnet allocator for the given aligned IPv4 CIDR block.
    ///
    /// Supported prefix lengths are `16..=30`. The network address, `.1`
    /// gateway address, and broadcast address are reserved and never handed out.
    pub fn new(network: Ipv4Addr, prefix_len: u8) -> Result<Self> {
        if !(MIN_PREFIX_LEN..=MAX_PREFIX_LEN).contains(&prefix_len) {
            bail!(
                "invalid IPv4 prefix length /{prefix_len}: expected /{MIN_PREFIX_LEN}..=/{MAX_PREFIX_LEN}"
            );
        }

        let mask = u32::MAX << (32 - prefix_len);
        let network_u32 = u32::from(network);
        if (network_u32 & !mask) != 0 {
            bail!(
                "network address {network}/{prefix_len} has host bits set; expected aligned network boundary"
            );
        }

        let broadcast_u32 = network_u32 | !mask;
        let gateway_u32 = network_u32
            .checked_add(1)
            .filter(|addr| *addr < broadcast_u32)
            .ok_or_else(|| anyhow::anyhow!("subnet {network}/{prefix_len} is too small"))?;

        Ok(Self {
            network,
            prefix_len,
            gateway: Ipv4Addr::from(gateway_u32),
            broadcast_u32,
            network_u32,
            by_name: BTreeMap::new(),
            allocated: BTreeSet::new(),
        })
    }

    /// Returns the default `10.89.0.0/24` stack subnet allocator.
    pub fn default_stack_subnet() -> Self {
        let mask = u32::MAX << (32 - DEFAULT_SUBNET_PREFIX_LEN);
        let network_u32 = u32::from(DEFAULT_SUBNET_NETWORK) & mask;
        let broadcast_u32 = network_u32 | !mask;
        Self {
            network: Ipv4Addr::from(network_u32),
            prefix_len: DEFAULT_SUBNET_PREFIX_LEN,
            gateway: Ipv4Addr::from(network_u32 + 1),
            broadcast_u32,
            network_u32,
            by_name: BTreeMap::new(),
            allocated: BTreeSet::new(),
        }
    }

    /// Returns the base network address.
    pub fn network(&self) -> Ipv4Addr {
        self.network
    }

    /// Returns the CIDR prefix length.
    pub fn prefix_len(&self) -> u8 {
        self.prefix_len
    }

    /// Returns the reserved `.1` gateway IPv4 address.
    pub fn gateway(&self) -> Ipv4Addr {
        self.gateway
    }

    /// Allocates an IPv4 address for `name`.
    ///
    /// Allocation is idempotent for the same normalized name (ASCII lowercase).
    /// Returns an error if `name` is empty/invalid or if the subnet pool is
    /// exhausted.
    pub fn allocate(&mut self, name: &str) -> Result<Ipv4Addr> {
        let key = normalize_name(name)?;
        if let Some(&existing) = self.by_name.get(&key) {
            return Ok(existing);
        }

        let first_host = self.network_u32 + 2;
        let Some(candidate) =
            (first_host..self.broadcast_u32).find(|addr| !self.allocated.contains(addr))
        else {
            bail!(
                "IPv4 subnet {}/{} exhausted; cannot allocate address for '{key}'",
                self.network,
                self.prefix_len
            );
        };

        let ip = Ipv4Addr::from(candidate);
        self.allocated.insert(candidate);
        self.by_name.insert(key, ip);
        Ok(ip)
    }

    /// Releases the IPv4 address assigned to `name`, if any.
    pub fn release(&mut self, name: &str) -> Option<Ipv4Addr> {
        let key = name.to_ascii_lowercase();
        let ip = self.by_name.remove(&key)?;
        self.allocated.remove(&u32::from(ip));
        Some(ip)
    }

    /// Looks up the IPv4 address currently assigned to `name`.
    pub fn lookup(&self, name: &str) -> Option<Ipv4Addr> {
        let key = name.to_ascii_lowercase();
        self.by_name.get(&key).copied()
    }

    /// Returns all active allocations in deterministic sorted order by name.
    pub fn entries(&self) -> Vec<(String, Ipv4Addr)> {
        self.by_name
            .iter()
            .map(|(name, ip)| (name.clone(), *ip))
            .collect()
    }

    /// Renders `/etc/hosts` lines in the format `<ip> <name> <name>.<domain>\n`.
    ///
    /// If `domain` is empty after trimming dots, renders `<ip> <name>\n`.
    pub fn render_hosts_entries(&self, domain: &str) -> String {
        let clean_domain = domain.trim().trim_matches('.');
        let mut out = String::new();
        for (name, ip) in self.entries() {
            if clean_domain.is_empty() {
                out.push_str(&format!("{ip} {name}\n"));
            } else {
                out.push_str(&format!("{ip} {name} {name}.{clean_domain}\n"));
            }
        }
        out
    }
}

fn normalize_name(name: &str) -> Result<String> {
    if name.is_empty() {
        bail!("service name cannot be empty");
    }
    if name.len() > 253 {
        bail!("service name exceeds maximum length of 253 bytes");
    }
    if name != name.trim() {
        bail!("service name cannot contain leading or trailing whitespace");
    }

    for label in name.split('.') {
        if label.is_empty() {
            bail!("service name '{name}' contains an empty label");
        }
        if label.len() > 63 {
            bail!("service name label '{label}' exceeds maximum length of 63 bytes");
        }
        if label.starts_with('-') || label.ends_with('-') {
            bail!("service name label '{label}' cannot start or end with '-'");
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            bail!("service name '{name}' contains invalid characters");
        }
    }

    Ok(name.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_subnet_properties() {
        let alloc = SubnetAllocator::default_stack_subnet();
        assert_eq!(alloc.network(), Ipv4Addr::new(10, 89, 0, 0));
        assert_eq!(alloc.prefix_len(), 24);
        assert_eq!(alloc.gateway(), Ipv4Addr::new(10, 89, 0, 1));
        assert!(alloc.entries().is_empty());
    }

    #[test]
    fn rejects_invalid_prefix_and_unaligned_network() {
        assert!(SubnetAllocator::new(Ipv4Addr::new(10, 0, 0, 0), 15).is_err());
        assert!(SubnetAllocator::new(Ipv4Addr::new(10, 0, 0, 0), 31).is_err());
        assert!(SubnetAllocator::new(Ipv4Addr::new(10, 0, 0, 0), 32).is_err());
        assert!(SubnetAllocator::new(Ipv4Addr::new(10, 89, 0, 1), 24).is_err());
        assert!(SubnetAllocator::new(Ipv4Addr::new(10, 89, 1, 0), 16).is_err());
    }

    #[test]
    fn allocates_idempotently_and_releases_for_reuse() {
        let mut alloc = SubnetAllocator::default_stack_subnet();
        let web1 = alloc.allocate("web").unwrap();
        let web2 = alloc.allocate("WEB").unwrap();
        let db = alloc.allocate("db").unwrap();

        assert_eq!(web1, Ipv4Addr::new(10, 89, 0, 2));
        assert_eq!(web1, web2);
        assert_eq!(db, Ipv4Addr::new(10, 89, 0, 3));
        assert_eq!(alloc.lookup("web"), Some(web1));
        assert_eq!(alloc.lookup("WEB"), Some(web1));
        assert_eq!(alloc.lookup("missing"), None);

        assert_eq!(alloc.release("web"), Some(web1));
        assert_eq!(alloc.release("web"), None);
        assert_eq!(alloc.lookup("web"), None);

        let cache = alloc.allocate("cache").unwrap();
        assert_eq!(cache, Ipv4Addr::new(10, 89, 0, 2));
    }

    #[test]
    fn rejects_invalid_service_names() {
        let mut alloc = SubnetAllocator::default_stack_subnet();
        assert!(alloc.allocate("").is_err());
        assert!(alloc.allocate(" web").is_err());
        assert!(alloc.allocate("web ").is_err());
        assert!(alloc.allocate("-web").is_err());
        assert!(alloc.allocate("web-").is_err());
        assert!(alloc.allocate("web..api").is_err());
        assert!(alloc.allocate("web/api").is_err());
        assert!(alloc.allocate("web api").is_err());
        let long = "a".repeat(64);
        assert!(alloc.allocate(&long).is_err());
    }

    #[test]
    fn slash_30_edge_case_and_exhaustion() {
        let mut alloc = SubnetAllocator::new(Ipv4Addr::new(10, 90, 0, 0), 30).unwrap();
        assert_eq!(alloc.gateway(), Ipv4Addr::new(10, 90, 0, 1));

        let only = alloc.allocate("solo").unwrap();
        assert_eq!(only, Ipv4Addr::new(10, 90, 0, 2));
        assert!(alloc.allocate("second").is_err());

        assert_eq!(alloc.release("solo"), Some(only));
        let reused = alloc.allocate("replacement").unwrap();
        assert_eq!(reused, only);
    }

    #[test]
    fn entries_and_render_hosts_are_sorted() {
        let mut alloc = SubnetAllocator::default_stack_subnet();
        let _ = alloc.allocate("redis").unwrap();
        let _ = alloc.allocate("api").unwrap();
        let _ = alloc.allocate("db").unwrap();

        assert_eq!(
            alloc.entries(),
            vec![
                ("api".to_string(), Ipv4Addr::new(10, 89, 0, 3)),
                ("db".to_string(), Ipv4Addr::new(10, 89, 0, 4)),
                ("redis".to_string(), Ipv4Addr::new(10, 89, 0, 2)),
            ]
        );

        let rendered = alloc.render_hosts_entries("phantom.local");
        assert_eq!(
            rendered,
            "10.89.0.3 api api.phantom.local\n\
             10.89.0.4 db db.phantom.local\n\
             10.89.0.2 redis redis.phantom.local\n"
        );

        let bare = alloc.render_hosts_entries("");
        assert_eq!(
            bare,
            "10.89.0.3 api\n\
             10.89.0.4 db\n\
             10.89.0.2 redis\n"
        );
    }
}
