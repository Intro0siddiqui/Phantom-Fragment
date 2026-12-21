//! Network Management
//!
//! Handles network namespace isolation and configuration.

use anyhow::{anyhow, Result};
use futures::stream::TryStreamExt;
use netlink_packet_route::link::LinkAttribute;
use nix::sched::{unshare, CloneFlags};
use rtnetlink::{new_connection, Handle, LinkUnspec, LinkVeth};
use std::net::IpAddr;

pub struct NetworkNamespace {
    _marker: std::marker::PhantomData<()>,
}

impl NetworkNamespace {
    /// Create a new network namespace for the current process.
    /// Automatically brings up the loopback interface (lo) which is required
    /// for proper network functionality in the new namespace.
    pub fn new() -> Option<Self> {
        match unshare(CloneFlags::CLONE_NEWNET) {
            Ok(_) => {
                // Bring up the loopback interface automatically
                if let Err(e) = Self::bring_up_loopback() {
                    log::warn!("Failed to bring up loopback interface: {}", e);
                    // Continue anyway as the namespace was created successfully
                }
                Some(Self {
                    _marker: std::marker::PhantomData,
                })
            }
            Err(e) => {
                log::warn!("Failed to create network namespace: {}", e);
                None
            }
        }
    }

    /// Bring up the loopback interface using raw libc ioctl syscalls.
    ///
    /// Async-signal-safe: allocates nothing, spawns no threads, and creates no
    /// Tokio runtime, making it safe to call inside a post-fork child process.
    fn bring_up_loopback() -> Result<()> {
        #[cfg(target_os = "linux")]
        {
            const SIOCGIFFLAGS: libc::c_ulong = 0x8913;
            const SIOCSIFFLAGS: libc::c_ulong = 0x8914;

            // SAFETY: `ifr` is zero-initialized and `"lo"` fits in IFNAMSIZ (16).
            unsafe {
                let fd = libc::socket(
                    libc::AF_INET,
                    libc::SOCK_DGRAM | libc::SOCK_CLOEXEC,
                    0,
                );
                if fd < 0 {
                    return Err(anyhow!(
                        "socket(AF_INET) failed: errno {}",
                        std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
                    ));
                }

                let mut ifr: libc::ifreq = std::mem::zeroed();
                ifr.ifr_name[0] = b'l' as libc::c_char;
                ifr.ifr_name[1] = b'o' as libc::c_char;

                if libc::ioctl(fd, SIOCGIFFLAGS as _, &mut ifr) < 0 {
                    let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
                    libc::close(fd);
                    return Err(anyhow!("ioctl(SIOCGIFFLAGS, lo) failed: errno {}", err));
                }

                ifr.ifr_ifru.ifru_flags |= libc::IFF_UP as libc::c_short;

                if libc::ioctl(fd, SIOCSIFFLAGS as _, &ifr) < 0 {
                    let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
                    libc::close(fd);
                    return Err(anyhow!("ioctl(SIOCSIFFLAGS, lo) failed: errno {}", err));
                }

                libc::close(fd);
            }
            Ok(())
        }
        #[cfg(not(target_os = "linux"))]
        {
            Err(anyhow!("bring_up_loopback is only supported on Linux"))
        }
    }
}

pub struct NetworkManager {
    handle: Handle,
}

impl NetworkManager {
    pub async fn new() -> Result<Self> {
        let (connection, handle, _) = new_connection()?;
        tokio::spawn(connection);
        Ok(Self { handle })
    }

    /// List all network interfaces
    pub async fn list_interfaces(&self) -> Result<Vec<String>> {
        let mut links = self.handle.link().get().execute();
        let mut names = Vec::new();

        while let Some(link) = links.try_next().await? {
            for nla in link.attributes {
                if let LinkAttribute::IfName(name) = nla {
                    names.push(name);
                }
            }
        }
        Ok(names)
    }

    /// Bring an interface UP
    pub async fn set_interface_up(&self, name: &str) -> Result<()> {
        let mut links = self.handle.link().get().execute();
        while let Some(link) = links.try_next().await? {
            let mut found = false;
            for nla in &link.attributes {
                if let LinkAttribute::IfName(n) = nla {
                    if n == name {
                        found = true;
                        break;
                    }
                }
            }

            if found {
                self.handle
                    .link()
                    .set(LinkUnspec::new_with_index(link.header.index).up().build())
                    .execute()
                    .await?;
                return Ok(());
            }
        }
        Err(anyhow::anyhow!("Interface {} not found", name))
    }

    /// Add an IP address to an interface
    pub async fn add_ip_address(&self, interface: &str, ip: IpAddr, prefix_len: u8) -> Result<()> {
        let mut links = self.handle.link().get().execute();
        while let Some(link) = links.try_next().await? {
            let mut found = false;
            for nla in &link.attributes {
                if let LinkAttribute::IfName(n) = nla {
                    if n == interface {
                        found = true;
                        break;
                    }
                }
            }

            if found {
                self.handle
                    .address()
                    .add(link.header.index, ip, prefix_len)
                    .execute()
                    .await?;
                return Ok(());
            }
        }
        Err(anyhow::anyhow!("Interface {} not found", interface))
    }

    /// Create a VETH pair
    pub async fn create_veth_pair(&self, host_name: &str, peer_name: &str) -> Result<()> {
        self.handle
            .link()
            .add(LinkVeth::new(host_name, peer_name).build())
            .execute()
            .await?;
        Ok(())
    }
}

// Legacy function for compatibility
pub async fn list_interfaces() -> Result<Vec<String>> {
    let manager = NetworkManager::new().await?;
    manager.list_interfaces().await
}
