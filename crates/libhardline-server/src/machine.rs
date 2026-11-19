//! What a pairing offer with no VPN asks of this machine: its network name
//! and its interface addresses ([`crate::addresses::AddressPolicy::Discover`]).
//! Behind a trait, so tests do not depend on the machine they run on, and
//! so this crate does no I/O: the machine this runs on is an adapter's
//! (`ThisMachine` in libhardline-tokio).

use std::net::IpAddr;

/// This machine's name and addresses on its networks.
pub trait Machine: Send + Sync {
    /// Its name on the local network: on macOS `<LocalHostName>.local`
    /// (`scutil --get LocalHostName`), elsewhere the host name.
    fn host_name(&self) -> Option<String>;
    /// Its interfaces' addresses that are up, not loopback and not IPv6
    /// link-local.
    fn interface_addresses(&self) -> Vec<IpAddr>;
}

/// Not loopback, not unspecified, and not IPv6 link-local (which needs a
/// scope a pairing address cannot carry).
pub fn usable(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => !v4.is_loopback() && !v4.is_unspecified(),
        IpAddr::V6(v6) => {
            !v6.is_loopback() && !v6.is_unspecified() && (v6.segments()[0] & 0xffc0) != 0xfe80
        }
    }
}

/// Whether `name` can be offered as a host name: 1 to 253 of ASCII
/// letters, digits, `-` and `.`. For a [`Machine`]'s `host_name`.
pub fn valid_host(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 253
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.'))
}

/// A machine for tests: the name and addresses it is given.
#[derive(Debug, Default, Clone)]
pub struct FakeMachine {
    /// What [`Machine::host_name`] returns.
    pub host_name: Option<String>,
    /// What [`Machine::interface_addresses`] returns.
    pub addresses: Vec<IpAddr>,
}

impl Machine for FakeMachine {
    fn host_name(&self) -> Option<String> {
        self.host_name.clone()
    }

    fn interface_addresses(&self) -> Vec<IpAddr> {
        self.addresses.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn link_local_and_loopback_are_not_offered() {
        assert!(usable(&"192.168.1.20".parse().unwrap()));
        assert!(usable(&"fd7a:115c:a1e0::1".parse().unwrap()));
        assert!(!usable(&"127.0.0.1".parse().unwrap()));
        assert!(!usable(&"::1".parse().unwrap()));
        assert!(!usable(&"fe80::1".parse().unwrap()));
        assert!(!usable(&"0.0.0.0".parse().unwrap()));
    }

    #[test]
    fn host_names_are_checked() {
        assert!(valid_host("mini-1.example.test"));
        assert!(!valid_host(&"x".repeat(254)));
        assert!(!valid_host(""));
        assert!(!valid_host("has space"));
    }
}
