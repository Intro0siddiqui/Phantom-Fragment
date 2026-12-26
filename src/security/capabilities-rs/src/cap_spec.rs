//! Safe-Rust parser and rootless-safe validator for `--cap-add` / `cap_add`.
//!
//! Normalizes capability names (case-insensitive, optional `CAP_` prefix),
//! rejects `ALL`, empty strings, NUL bytes, unknown capabilities, and a
//! denylist of host-dangerous capabilities that violate Phantom Fragment's
//! rootless-safe confinement model.

use crate::CapabilityError;
use caps::Capability;
use std::collections::BTreeSet;
use std::str::FromStr;

/// Host-dangerous capabilities explicitly denied for `--cap-add` / `cap_add`.
///
/// These capabilities either escape namespace isolation, load kernel code,
/// touch raw hardware/kernel memory, alter host clocks or MAC policy, or
/// expose kernel diagnostics/eBPF/perf subsystems.
pub const DENIED_CAPABILITIES: &[&str] = &[
    "CAP_SYS_ADMIN",
    "CAP_SYS_MODULE",
    "CAP_SYS_RAWIO",
    "CAP_SYS_BOOT",
    "CAP_SYS_TIME",
    "CAP_BPF",
    "CAP_PERFMON",
    "CAP_MAC_ADMIN",
    "CAP_MAC_OVERRIDE",
    "CAP_SYSLOG",
];

/// A validated, rootless-safe Linux capability parsed from user input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ValidatedCap {
    cap: Capability,
    name: &'static str,
}

impl ValidatedCap {
    /// Canonical uppercase capability name including the `CAP_` prefix.
    pub fn as_str(&self) -> &'static str {
        self.name
    }

    /// Linux capability bit index (`0..=63`).
    pub fn index(&self) -> u8 {
        self.cap.index()
    }

    /// Underlying `caps::Capability` value.
    pub fn capability(&self) -> Capability {
        self.cap
    }
}

/// Normalize a raw capability string to uppercase with a `CAP_` prefix.
///
/// Rejects empty strings, whitespace-only strings, NUL bytes, and `ALL`.
pub fn normalize_cap_name(raw: &str) -> Result<String, CapabilityError> {
    if raw.contains('\0') {
        return Err(CapabilityError::InvalidCap(
            "capability name must not contain NUL bytes".to_string(),
        ));
    }

    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CapabilityError::InvalidCap(
            "capability name must not be empty".to_string(),
        ));
    }

    let upper = trimmed.to_ascii_uppercase();
    if upper == "ALL" || upper == "CAP_ALL" {
        return Err(CapabilityError::DisallowedCap(
            "ALL is not permitted; specify individual rootless-safe capabilities".to_string(),
        ));
    }

    let canonical = if upper.starts_with("CAP_") {
        upper
    } else {
        format!("CAP_{upper}")
    };

    Ok(canonical)
}

/// Parse and validate a single `--cap-add` / `cap_add` specification.
///
/// Fails closed if the input is empty, contains NUL bytes, is `ALL`, is not a
/// recognized Linux capability, or is on [`DENIED_CAPABILITIES`].
pub fn parse_cap_spec(raw: &str) -> Result<ValidatedCap, CapabilityError> {
    let canonical = normalize_cap_name(raw)?;

    if DENIED_CAPABILITIES.contains(&canonical.as_str()) {
        return Err(CapabilityError::DisallowedCap(format!(
            "{canonical} is denied under rootless-safe confinement"
        )));
    }

    let cap = Capability::from_str(&canonical)
        .map_err(|_| CapabilityError::InvalidCap(format!("unknown capability '{raw}'")))?;

    // Store the canonical name from `caps::Capability::to_string()` lookup or a
    // static match via `DENIED_CAPABILITIES` isn't needed — `caps::Capability`
    // doesn't expose `&'static str`, so format via `to_string` helper below.
    let name = static_cap_name(cap).ok_or_else(|| {
        CapabilityError::InvalidCap(format!("unsupported capability '{canonical}'"))
    })?;

    Ok(ValidatedCap { cap, name })
}

/// Parse, validate, and deduplicate a slice of capability specifications.
///
/// Preserves deterministic sorted order by canonical capability name.
pub fn parse_cap_list(raw_caps: &[String]) -> Result<Vec<ValidatedCap>, CapabilityError> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for raw in raw_caps {
        let validated = parse_cap_spec(raw)?;
        if seen.insert(validated.as_str()) {
            out.push(validated);
        }
    }
    out.sort_by_key(ValidatedCap::as_str);
    Ok(out)
}

/// Compute a 64-bit Linux capability bitmask from validated capabilities.
pub fn caps_to_mask(caps: &[ValidatedCap]) -> Result<u64, CapabilityError> {
    let mut mask = 0u64;
    for cap in caps {
        let idx = u32::from(cap.index());
        if idx >= 64 {
            return Err(CapabilityError::InvalidCap(format!(
                "capability {} index {} exceeds 64-bit mask",
                cap.as_str(),
                idx
            )));
        }
        mask |= 1u64 << idx;
    }
    Ok(mask)
}

/// Convenience helper: return canonical names for a validated list.
pub fn canonical_names(caps: &[ValidatedCap]) -> Vec<String> {
    caps.iter().map(|c| c.as_str().to_string()).collect()
}

/// Map a `caps::Capability` to its canonical static `CAP_*` name.
fn static_cap_name(cap: Capability) -> Option<&'static str> {
    let name = match cap {
        Capability::CAP_CHOWN => "CAP_CHOWN",
        Capability::CAP_DAC_OVERRIDE => "CAP_DAC_OVERRIDE",
        Capability::CAP_DAC_READ_SEARCH => "CAP_DAC_READ_SEARCH",
        Capability::CAP_FOWNER => "CAP_FOWNER",
        Capability::CAP_FSETID => "CAP_FSETID",
        Capability::CAP_KILL => "CAP_KILL",
        Capability::CAP_SETGID => "CAP_SETGID",
        Capability::CAP_SETUID => "CAP_SETUID",
        Capability::CAP_SETPCAP => "CAP_SETPCAP",
        Capability::CAP_LINUX_IMMUTABLE => "CAP_LINUX_IMMUTABLE",
        Capability::CAP_NET_BIND_SERVICE => "CAP_NET_BIND_SERVICE",
        Capability::CAP_NET_BROADCAST => "CAP_NET_BROADCAST",
        Capability::CAP_NET_ADMIN => "CAP_NET_ADMIN",
        Capability::CAP_NET_RAW => "CAP_NET_RAW",
        Capability::CAP_IPC_LOCK => "CAP_IPC_LOCK",
        Capability::CAP_IPC_OWNER => "CAP_IPC_OWNER",
        Capability::CAP_SYS_MODULE => "CAP_SYS_MODULE",
        Capability::CAP_SYS_RAWIO => "CAP_SYS_RAWIO",
        Capability::CAP_SYS_CHROOT => "CAP_SYS_CHROOT",
        Capability::CAP_SYS_PTRACE => "CAP_SYS_PTRACE",
        Capability::CAP_SYS_PACCT => "CAP_SYS_PACCT",
        Capability::CAP_SYS_ADMIN => "CAP_SYS_ADMIN",
        Capability::CAP_SYS_BOOT => "CAP_SYS_BOOT",
        Capability::CAP_SYS_NICE => "CAP_SYS_NICE",
        Capability::CAP_SYS_RESOURCE => "CAP_SYS_RESOURCE",
        Capability::CAP_SYS_TIME => "CAP_SYS_TIME",
        Capability::CAP_SYS_TTY_CONFIG => "CAP_SYS_TTY_CONFIG",
        Capability::CAP_MKNOD => "CAP_MKNOD",
        Capability::CAP_LEASE => "CAP_LEASE",
        Capability::CAP_AUDIT_WRITE => "CAP_AUDIT_WRITE",
        Capability::CAP_AUDIT_CONTROL => "CAP_AUDIT_CONTROL",
        Capability::CAP_SETFCAP => "CAP_SETFCAP",
        Capability::CAP_MAC_OVERRIDE => "CAP_MAC_OVERRIDE",
        Capability::CAP_MAC_ADMIN => "CAP_MAC_ADMIN",
        Capability::CAP_SYSLOG => "CAP_SYSLOG",
        Capability::CAP_WAKE_ALARM => "CAP_WAKE_ALARM",
        Capability::CAP_BLOCK_SUSPEND => "CAP_BLOCK_SUSPEND",
        Capability::CAP_AUDIT_READ => "CAP_AUDIT_READ",
        Capability::CAP_PERFMON => "CAP_PERFMON",
        Capability::CAP_BPF => "CAP_BPF",
        Capability::CAP_CHECKPOINT_RESTORE => "CAP_CHECKPOINT_RESTORE",
        _ => return None,
    };
    Some(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_case_and_prefix() {
        let a = parse_cap_spec("net_bind_service").unwrap();
        let b = parse_cap_spec("NET_BIND_SERVICE").unwrap();
        let c = parse_cap_spec("cap_net_bind_service").unwrap();
        let d = parse_cap_spec("  CAP_NET_BIND_SERVICE  ").unwrap();
        assert_eq!(a.as_str(), "CAP_NET_BIND_SERVICE");
        assert_eq!(a, b);
        assert_eq!(b, c);
        assert_eq!(c, d);
        assert_eq!(a.index(), 10);
    }

    #[test]
    fn accepts_common_rootless_safe_caps() {
        for raw in [
            "NET_BIND_SERVICE",
            "CHOWN",
            "FOWNER",
            "SETUID",
            "SETGID",
            "DAC_OVERRIDE",
            "NET_RAW",
            "NET_ADMIN",
            "KILL",
        ] {
            let cap = parse_cap_spec(raw).unwrap_or_else(|e| panic!("expected {raw} ok: {e}"));
            assert!(cap.as_str().starts_with("CAP_"));
        }
    }

    #[test]
    fn rejects_all_empty_nul_and_unknown() {
        for bad in ["ALL", "all", "CAP_ALL", "", "   ", "CAP_FOOBAR", "bogus"] {
            assert!(parse_cap_spec(bad).is_err(), "expected error for {bad:?}");
        }
        assert!(parse_cap_spec("NET_BIND_SERVICE\0").is_err());
        assert!(parse_cap_spec("CAP_\0CHOWN").is_err());
    }

    #[test]
    fn rejects_all_host_dangerous_capabilities() {
        for denied in DENIED_CAPABILITIES {
            let err = parse_cap_spec(denied).expect_err(&format!("expected {denied} denied"));
            assert!(
                matches!(err, CapabilityError::DisallowedCap(_)),
                "wrong error variant for {denied}: {err:?}"
            );
            // Also verify lowercase without prefix is denied.
            let short = denied.strip_prefix("CAP_").unwrap().to_ascii_lowercase();
            assert!(matches!(
                parse_cap_spec(&short),
                Err(CapabilityError::DisallowedCap(_))
            ));
        }
    }

    #[test]
    fn deduplicates_sorts_and_computes_mask() {
        let input = vec![
            "net_bind_service".to_string(),
            "CAP_CHOWN".to_string(),
            "CAP_NET_BIND_SERVICE".to_string(),
        ];
        let parsed = parse_cap_list(&input).unwrap();
        assert_eq!(
            canonical_names(&parsed),
            vec!["CAP_CHOWN", "CAP_NET_BIND_SERVICE"]
        );
        let mask = caps_to_mask(&parsed).unwrap();
        assert_eq!(mask, (1u64 << 0) | (1u64 << 10));
    }

    #[test]
    fn empty_list_yields_zero_mask() {
        let parsed = parse_cap_list(&[]).unwrap();
        assert!(parsed.is_empty());
        assert_eq!(caps_to_mask(&parsed).unwrap(), 0);
    }
}
