#![deny(unsafe_code)]

use caps::{CapSet, Capability};
use std::str::FromStr;
use thiserror::Error;

pub mod cap_spec;

#[derive(Error, Debug)]
pub enum CapabilityError {
    #[error("Caps error: {0}")]
    Caps(#[from] caps::errors::CapsError),
    #[error("Invalid capability: {0}")]
    InvalidCap(String),
    #[error("Disallowed capability: {0}")]
    DisallowedCap(String),
}

/// Drop a capability from `set` if it is currently present.
///
/// Checking presence first avoids spurious `EPERM`/`EINVAL` errors on
/// unprivileged processes whose sets are already empty, while still failing
/// closed if a held capability cannot be dropped.
fn drop_if_present(set: CapSet, cap_name: &str, cap: Capability) -> Result<(), CapabilityError> {
    if matches!(caps::has_cap(None, set, cap), Ok(false)) {
        return Ok(());
    }
    if let Err(e) = caps::drop(None, set, cap) {
        log::warn!(
            "Failed to drop {:?} capability {}: {}",
            set,
            cap_name,
            e
        );
        return Err(CapabilityError::Caps(e));
    }
    Ok(())
}

pub fn drop_capabilities(caps_to_drop: &[&str]) -> Result<(), CapabilityError> {
    let mut parsed = Vec::with_capacity(caps_to_drop.len());
    for cap_str in caps_to_drop {
        let upper = cap_str.to_uppercase();
        // Ensure CAP_ prefix for parsing
        let cap_name = if upper.starts_with("CAP_") {
            upper
        } else {
            format!("CAP_{}", upper)
        };

        let cap = Capability::from_str(&cap_name)
            .map_err(|_| CapabilityError::InvalidCap(cap_str.to_string()))?;
        parsed.push((cap_name, cap));
    }

    // `PR_CAPBSET_DROP` requires CAP_SETPCAP in the Effective set. On an
    // unprivileged host process (`CapEff == 0`), skip the bounding drop rather
    // than failing with EPERM; inside a user namespace or privileged process
    // where CAP_SETPCAP is held, drop it and fail closed on error.
    let can_drop_bounding =
        caps::has_cap(None, CapSet::Effective, Capability::CAP_SETPCAP).unwrap_or(false);

    // Drop Ambient and Bounding before Effective/Permitted so CAP_SETPCAP
    // remains available while clearing the bounding set for all requested caps.
    for (cap_name, cap) in &parsed {
        drop_if_present(CapSet::Ambient, cap_name, *cap)?;
        if can_drop_bounding {
            drop_if_present(CapSet::Bounding, cap_name, *cap)?;
        } else {
            log::debug!(
                "Skipping bounding drop for {} (CAP_SETPCAP not in effective set)",
                cap_name
            );
        }
    }
    for (cap_name, cap) in &parsed {
        drop_if_present(CapSet::Effective, cap_name, *cap)?;
        drop_if_present(CapSet::Permitted, cap_name, *cap)?;
        drop_if_present(CapSet::Inheritable, cap_name, *cap)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_drop_capabilities_absent_succeeds_unprivileged() {
        // An unprivileged process with empty Effective/Permitted/Ambient sets
        // should succeed when asked to drop capabilities it does not hold.
        if !caps::has_cap(None, CapSet::Effective, Capability::CAP_SYS_ADMIN).unwrap_or(false)
            && !caps::has_cap(None, CapSet::Effective, Capability::CAP_NET_RAW).unwrap_or(false)
        {
            assert!(drop_capabilities(&["cap_sys_admin", "net_raw"]).is_ok());
        }
    }

    #[test]
    fn test_drop_capabilities_invalid_name_rejected() {
        let err = drop_capabilities(&["not_a_real_cap"]).unwrap_err();
        assert!(matches!(err, CapabilityError::InvalidCap(_)));
    }
}
