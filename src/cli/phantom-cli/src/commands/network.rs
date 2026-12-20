use anyhow::Result;
use colored::*;

#[derive(clap::Subcommand, Debug, Clone)]
pub enum NetworkCommands {
    /// List all network interfaces
    List,
    /// Bring an interface up
    Up {
        /// Interface name
        name: String,
    },
    /// Add an IP address to an interface
    AddIp {
        /// Interface name
        interface: String,
        /// IP address with prefix (e.g., 192.168.1.10/24)
        ip: String,
    },
    /// Create a VETH pair
    CreateVeth {
        /// Host interface name
        host_name: String,
        /// Peer interface name
        peer_name: String,
    },
}

use crate::commands::CommandContext;

pub async fn exec(_ctx: CommandContext<'_>, command: NetworkCommands) -> Result<()> {
    use network_rs::NetworkManager;

    let manager = NetworkManager::new().await?;

    match command {
        NetworkCommands::List => {
            println!("{}", "Network Interfaces".cyan().bold());
            println!("{}", "─".repeat(60).dimmed());

            let interfaces = manager.list_interfaces().await?;
            if interfaces.is_empty() {
                println!("{}", "No interfaces found".dimmed());
            } else {
                for (i, name) in interfaces.iter().enumerate() {
                    println!("  {}. {}", i + 1, name.cyan());
                }
                println!("\n{} {} interface(s) found", "→".green(), interfaces.len());
            }
        }
        NetworkCommands::Up { name } => {
            println!("{} Bringing up interface: {}", "→".yellow(), name.cyan());
            manager.set_interface_up(&name).await?;
            println!(
                "{} Interface '{}' is now up",
                "✓".green().bold(),
                name.cyan()
            );
        }
        NetworkCommands::AddIp { interface, ip } => {
            let (ip_addr, prefix_len) = parse_ip_cidr(&ip)?;

            println!(
                "{} Adding IP {} to interface: {}",
                "→".yellow(),
                ip.cyan(),
                interface.cyan()
            );
            manager
                .add_ip_address(&interface, ip_addr, prefix_len)
                .await?;
            println!(
                "{} Added {}/{} to '{}'",
                "✓".green().bold(),
                ip_addr,
                prefix_len,
                interface.cyan()
            );
        }
        NetworkCommands::CreateVeth {
            host_name,
            peer_name,
        } => {
            println!(
                "{} Creating VETH pair: {} <-> {}",
                "→".yellow(),
                host_name.cyan(),
                peer_name.cyan()
            );
            manager.create_veth_pair(&host_name, &peer_name).await?;
            println!(
                "{} Created VETH pair '{}' and '{}'",
                "✓".green().bold(),
                host_name.cyan(),
                peer_name.cyan()
            );
        }
    }

    Ok(())
}

fn parse_ip_cidr(ip: &str) -> Result<(std::net::IpAddr, u8)> {
    if let Some((addr_str, prefix_str)) = ip.split_once('/') {
        let addr: std::net::IpAddr = addr_str
            .parse()
            .map_err(|e| anyhow::anyhow!("Invalid IP address '{}': {}", addr_str, e))?;
        let prefix: u8 = prefix_str
            .parse()
            .map_err(|e| anyhow::anyhow!("Invalid CIDR prefix length '{}': {}", prefix_str, e))?;
        let max_prefix = match addr {
            std::net::IpAddr::V4(_) => 32,
            std::net::IpAddr::V6(_) => 128,
        };
        if prefix > max_prefix {
            anyhow::bail!(
                "CIDR prefix length /{} out of range for {} (max /{})",
                prefix,
                addr,
                max_prefix
            );
        }
        Ok((addr, prefix))
    } else {
        let addr: std::net::IpAddr = ip
            .parse()
            .map_err(|e| anyhow::anyhow!("Invalid IP address '{}': {}", ip, e))?;
        let default_prefix = match addr {
            std::net::IpAddr::V4(_) => 24,
            std::net::IpAddr::V6(_) => 64,
        };
        Ok((addr, default_prefix))
    }
}

#[cfg(test)]
mod tests {
    use super::parse_ip_cidr;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    #[test]
    fn parses_valid_ipv4_and_ipv6_cidr() {
        assert_eq!(
            parse_ip_cidr("192.168.1.10/24").unwrap(),
            (IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)), 24)
        );
        assert_eq!(
            parse_ip_cidr("10.0.0.1").unwrap(),
            (IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 24)
        );
        assert_eq!(
            parse_ip_cidr("fd00::1/64").unwrap(),
            (IpAddr::V6("fd00::1".parse::<Ipv6Addr>().unwrap()), 64)
        );
        assert_eq!(
            parse_ip_cidr("fd00::1").unwrap(),
            (IpAddr::V6("fd00::1".parse::<Ipv6Addr>().unwrap()), 64)
        );
    }

    #[test]
    fn rejects_invalid_cidr_prefixes() {
        assert!(parse_ip_cidr("192.168.1.10/abc").is_err());
        assert!(parse_ip_cidr("192.168.1.10/").is_err());
        assert!(parse_ip_cidr("192.168.1.10/33").is_err());
        assert!(parse_ip_cidr("fd00::1/129").is_err());
        assert!(parse_ip_cidr("192.168.1.10/24/16").is_err());
        assert!(parse_ip_cidr("not-an-ip/24").is_err());
    }
}
