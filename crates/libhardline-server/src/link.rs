//! Which addresses a pairing offer carries, in the order a client tries
//! them, and the small address helpers the listener needs.
//!
//! * With a VPN, its address comes first.
//! * With no VPN and a binding other machines can reach, this machine's
//!   network name ([`Machine::host_name`]) comes next, with the first port
//!   bound off loopback.
//! * Then each bound address, with `0.0.0.0` replaced by the interfaces'
//!   IPv4 addresses and `::` by all of them ([`Machine::interface_addresses`]).
//! * An offer only this machine could reach is refused
//!   ([`OnlyThisMachine`]), unless the policy asks for loopback.
//!
//! Nothing here does I/O except through the [`Machine`] it is given, which
//! an adapter calls off its event loop.

use std::fmt;
use std::net::{IpAddr, SocketAddr};

use crate::machine::Machine;

/// The port a bare listen address gets from [`normalize_listen`].
pub const DEFAULT_PORT: u16 = 7347;

/// `<addr>:<port>`, adding [`DEFAULT_PORT`] to a bare address.
pub fn normalize_listen(addr: &str) -> String {
    let addr = addr.trim();
    if addr.parse::<SocketAddr>().is_ok() {
        return addr.to_string();
    }
    if let Ok(ip) = addr.parse::<IpAddr>() {
        return SocketAddr::new(ip, DEFAULT_PORT).to_string();
    }
    match addr.rsplit_once(':') {
        Some((_, port)) if port.parse::<u16>().is_ok() => addr.to_string(),
        _ => format!("{addr}:{DEFAULT_PORT}"),
    }
}

fn host_of(address: &str) -> &str {
    let host = address.rsplit_once(':').map_or(address, |(host, _)| host);
    host.trim_start_matches('[').trim_end_matches(']')
}

/// Whether only this machine can reach `address`: `127.0.0.0/8`, `::1`
/// or `localhost`.
pub fn is_loopback(address: &str) -> bool {
    let host = host_of(address);
    host.eq_ignore_ascii_case("localhost")
        || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// Whether `address` is `0.0.0.0` or `::`, every address.
pub fn is_unspecified(address: &str) -> bool {
    address
        .parse::<SocketAddr>()
        .is_ok_and(|a| a.ip().is_unspecified())
}

/// The port of the first bound `127.0.0.1` address: the one a VPN's
/// forward to `127.0.0.1:<port>` reaches.
pub fn forward_port(bound: &[String]) -> Option<u16> {
    bound.iter().find_map(|a| {
        a.parse::<SocketAddr>()
            .ok()
            .filter(|a| a.ip() == IpAddr::from([127, 0, 0, 1]))
            .map(|a| a.port())
    })
}

/// A device name: 1 to 64 of ASCII letters, digits, `.`, `_` and `-`.
pub fn valid_name(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

/// A pairing offer's addresses, in the order a client tries them: the
/// VPN's, this machine's name (with the first bound port off loopback),
/// then each bound address, `0.0.0.0` and `::` replaced by the
/// interfaces' addresses (IPv4 for `0.0.0.0`, both for `::`). No address
/// twice.
pub fn offer_addresses(
    bound: &[String],
    vpn: Option<&str>,
    host_name: Option<&str>,
    interfaces: &[IpAddr],
) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut push = |a: String| {
        if !out.contains(&a) {
            out.push(a);
        }
    };
    if let Some(vpn) = vpn {
        push(vpn.to_string());
    }
    if let Some(host) = host_name
        && let Some(port) = bound
            .iter()
            .filter(|a| !is_loopback(a))
            .find_map(|a| a.parse::<SocketAddr>().ok().map(|a| a.port()))
    {
        push(format!("{host}:{port}"));
    }
    for address in bound {
        match address.parse::<SocketAddr>() {
            Ok(a) if a.ip().is_unspecified() => {
                for ip in interfaces {
                    if a.is_ipv6() || ip.is_ipv4() {
                        push(SocketAddr::new(*ip, a.port()).to_string());
                    }
                }
            }
            _ => push(address.clone()),
        }
    }
    out
}

/// Where the server's VPN stands, for [`AddressPolicy::offer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VpnOffer<'a> {
    /// No VPN is set: this machine's name is offered.
    None,
    /// A VPN is set but gave no address (not running, no forward, no
    /// name): the machine's name is not offered.
    Unreached,
    /// A VPN is set and forwards to the listener at this address.
    At(&'a str),
}

/// How a server chooses the addresses its pairing offers carry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AddressPolicy {
    /// From the bound addresses, the VPN and the [`Machine`]: its name and
    /// interface addresses, as [`offer_addresses`] orders them. An offer
    /// only this machine could reach is refused.
    Discover,
    /// Exactly these addresses, in this order; nothing is discovered or
    /// refused.
    Fixed(Vec<String>),
    /// The bound loopback addresses only, for a server and client on one
    /// machine (tests and examples); nothing is discovered or refused.
    LoopbackOnly,
}

/// Why [`AddressPolicy::Discover`] refused: every address it found is one
/// only this machine can reach.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OnlyThisMachine {
    /// The addresses it found, or the bound addresses when it found none.
    pub addresses: Vec<String>,
}

impl fmt::Display for OnlyThisMachine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "only reachable from this machine ({})",
            self.addresses.join(", ")
        )
    }
}

impl std::error::Error for OnlyThisMachine {}

impl AddressPolicy {
    /// The addresses an offer carries now, given the addresses `bound`
    /// (as bound, a port 0 replaced by the OS's) and the VPN's state.
    /// [`AddressPolicy::Discover`] asks `machine` for its name only with
    /// no VPN and a binding off loopback, and for its interfaces only when
    /// `0.0.0.0` or `::` is bound. `machine`'s calls may block; call this
    /// off an event loop.
    pub fn offer(
        &self,
        bound: &[String],
        vpn: VpnOffer<'_>,
        machine: &dyn Machine,
    ) -> Result<Vec<String>, OnlyThisMachine> {
        match self {
            AddressPolicy::Fixed(addresses) => Ok(addresses.clone()),
            AddressPolicy::LoopbackOnly => {
                Ok(bound.iter().filter(|a| is_loopback(a)).cloned().collect())
            }
            AddressPolicy::Discover => {
                let reachable = bound.iter().any(|a| !is_loopback(a));
                let host_name = (vpn == VpnOffer::None && reachable)
                    .then(|| machine.host_name())
                    .flatten();
                let interfaces = if bound.iter().any(|a| is_unspecified(a)) {
                    machine.interface_addresses()
                } else {
                    Vec::new()
                };
                let vpn_address = match vpn {
                    VpnOffer::At(address) => Some(address),
                    _ => None,
                };
                let addresses =
                    offer_addresses(bound, vpn_address, host_name.as_deref(), &interfaces);
                if addresses.iter().any(|a| !is_loopback(a)) {
                    Ok(addresses)
                } else if addresses.is_empty() {
                    Err(OnlyThisMachine {
                        addresses: bound.to_vec(),
                    })
                } else {
                    Err(OnlyThisMachine { addresses })
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::machine::FakeMachine;

    fn strings(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    fn ips(list: &[&str]) -> Vec<IpAddr> {
        list.iter().map(|s| s.parse().unwrap()).collect()
    }

    #[test]
    fn listen_addresses_get_the_default_port() {
        assert_eq!(normalize_listen("127.0.0.1"), "127.0.0.1:7347");
        assert_eq!(normalize_listen("100.64.0.1:9000"), "100.64.0.1:9000");
        assert_eq!(normalize_listen("::1"), "[::1]:7347");
        assert_eq!(normalize_listen("[::1]:80"), "[::1]:80");
        assert_eq!(
            normalize_listen("mini.example.test"),
            "mini.example.test:7347"
        );
        assert_eq!(
            normalize_listen("mini.example.test:1"),
            "mini.example.test:1"
        );
    }

    #[test]
    fn names() {
        assert!(valid_name("s23"));
        assert!(valid_name("t3-code.mini_1"));
        assert!(!valid_name(""));
        assert!(!valid_name("has space"));
        assert!(!valid_name(&"x".repeat(65)));
    }

    #[test]
    fn every_address_binding_offers_the_interfaces() {
        let interfaces = ips(&["192.168.1.20", "fd7a:115c:a1e0::5", "10.0.0.7"]);
        assert_eq!(
            offer_addresses(&strings(&["0.0.0.0:7347"]), None, None, &interfaces),
            vec!["192.168.1.20:7347", "10.0.0.7:7347"]
        );
        assert_eq!(
            offer_addresses(&strings(&["[::]:7347"]), None, None, &interfaces),
            vec![
                "192.168.1.20:7347",
                "[fd7a:115c:a1e0::5]:7347",
                "10.0.0.7:7347"
            ]
        );
    }

    #[test]
    fn the_name_comes_first_with_no_vpn_and_the_vpn_first_with_one() {
        let interfaces = ips(&["192.168.1.20"]);
        assert_eq!(
            offer_addresses(
                &strings(&["127.0.0.1:7347", "0.0.0.0:7400"]),
                None,
                Some("mini.local"),
                &interfaces
            ),
            vec!["mini.local:7400", "127.0.0.1:7347", "192.168.1.20:7400"]
        );
        assert_eq!(
            offer_addresses(
                &strings(&["192.168.1.20:7347"]),
                None,
                Some("mini.local"),
                &[]
            ),
            vec!["mini.local:7347", "192.168.1.20:7347"]
        );
        assert_eq!(
            offer_addresses(
                &strings(&["127.0.0.1:7347"]),
                Some("mini.example.test:7347"),
                None,
                &[]
            ),
            vec!["mini.example.test:7347", "127.0.0.1:7347"]
        );
        // Loopback alone gets no name.
        assert_eq!(
            offer_addresses(&strings(&["127.0.0.1:7347"]), None, Some("mini.local"), &[]),
            vec!["127.0.0.1:7347"]
        );
    }

    #[test]
    fn loopback_and_the_forward_port() {
        assert!(is_loopback("127.0.0.1:7347"));
        assert!(is_loopback("127.0.0.2:7347"));
        assert!(is_loopback("[::1]:7347"));
        assert!(is_loopback("localhost:7347"));
        assert!(!is_loopback("0.0.0.0:7347"));
        assert!(!is_loopback("mini.local:7347"));
        assert!(is_unspecified("0.0.0.0:7347"));
        assert!(is_unspecified("[::]:7347"));
        assert!(!is_unspecified("127.0.0.1:7347"));
        assert_eq!(
            forward_port(&strings(&["[::1]:9", "0.0.0.0:7400", "127.0.0.1:7401"])),
            Some(7401)
        );
        assert_eq!(
            forward_port(&strings(&["0.0.0.0:7347", "[::1]:7347"])),
            None
        );
    }

    fn machine() -> FakeMachine {
        FakeMachine {
            host_name: Some("mini.local".to_string()),
            addresses: ips(&["192.168.1.20", "fd7a:115c:a1e0::5"]),
        }
    }

    #[test]
    fn discover_asks_the_machine_as_the_daemon_did() {
        let policy = AddressPolicy::Discover;
        // No VPN, every address bound: the name, then the interfaces.
        assert_eq!(
            policy.offer(&strings(&["0.0.0.0:7347"]), VpnOffer::None, &machine()),
            Ok(strings(&["mini.local:7347", "192.168.1.20:7347"]))
        );
        // A VPN with an address: it comes first, and no name is asked for.
        assert_eq!(
            policy.offer(
                &strings(&["127.0.0.1:7347", "0.0.0.0:7400"]),
                VpnOffer::At("mini.example.test:443"),
                &machine()
            ),
            Ok(strings(&[
                "mini.example.test:443",
                "127.0.0.1:7347",
                "192.168.1.20:7400"
            ]))
        );
        // A VPN that gave no address still keeps the name out.
        assert_eq!(
            policy.offer(
                &strings(&["192.168.1.20:7347"]),
                VpnOffer::Unreached,
                &machine()
            ),
            Ok(strings(&["192.168.1.20:7347"]))
        );
    }

    #[test]
    fn discover_refuses_an_offer_only_this_machine_can_reach() {
        let policy = AddressPolicy::Discover;
        let err = policy
            .offer(&strings(&["127.0.0.1:7347"]), VpnOffer::None, &machine())
            .unwrap_err();
        assert_eq!(err.addresses, strings(&["127.0.0.1:7347"]));
        assert!(err.to_string().contains("only reachable from this machine"));
        // Every address bound, but no interface up: the bound list is shown.
        let bare = FakeMachine::default();
        let err = policy
            .offer(&strings(&["0.0.0.0:7347"]), VpnOffer::Unreached, &bare)
            .unwrap_err();
        assert_eq!(err.addresses, strings(&["0.0.0.0:7347"]));
    }

    #[test]
    fn fixed_and_loopback_only_ask_nothing_and_refuse_nothing() {
        let bound = strings(&["127.0.0.1:7347", "[::1]:7347", "0.0.0.0:7400"]);
        let fixed = AddressPolicy::Fixed(strings(&["edge.example.test:443"]));
        assert_eq!(
            fixed.offer(&bound, VpnOffer::None, &machine()),
            Ok(strings(&["edge.example.test:443"]))
        );
        assert_eq!(
            AddressPolicy::LoopbackOnly.offer(&bound, VpnOffer::None, &machine()),
            Ok(strings(&["127.0.0.1:7347", "[::1]:7347"]))
        );
    }
}
