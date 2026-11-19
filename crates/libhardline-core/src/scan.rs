//! Reading a pairing input: the pairing URL
//! `<scheme>://<host>:<port>/pair#<prefix>…` or the bare `<prefix>…`
//! string, with the profile's scheme and pairing prefix, as typed, opened
//! as a link or read from a QR code by the app.

use libhardline_proto::{PairingPayload, Profile};

/// The server a pairing input names, and what to call it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pairing {
    /// What the pairing string carries.
    pub payload: PairingPayload,
    /// The first DNS label of the URL's host, or of the first address's
    /// host for a bare string: `m4` for `m4.tail1a2b3c.ts.net`. An IP
    /// address is kept whole.
    pub server: String,
}

/// Reads a pairing input in either of its forms, the URL or the bare
/// string, under `profile`. Surrounding whitespace is ignored. A pairing
/// string with no addresses is refused.
pub fn read(profile: &Profile, input: &str) -> Result<Pairing, String> {
    let text = input.trim();
    let payload = PairingPayload::decode(profile, text).map_err(|e| e.to_string())?;
    if payload.addresses.is_empty() {
        return Err("the pairing string has no addresses".to_string());
    }
    // `decode` has checked that a URL's host is one of the addresses.
    let address = text
        .strip_prefix(&*profile.url_scheme)
        .and_then(|rest| rest.strip_prefix("://"))
        .and_then(|rest| rest.split('/').next())
        .unwrap_or(&payload.addresses[0]);
    Ok(Pairing {
        server: server_name(address),
        payload,
    })
}

impl Pairing {
    /// The link without its loopback addresses ([`is_loopback`]), for a
    /// device that does not run the server itself: the others in their
    /// order, with the name from the first of them when it came from a
    /// loopback one. `None` when every address is a loopback one.
    pub fn without_loopback(mut self) -> Option<Pairing> {
        let before = self.payload.addresses.len();
        self.payload.addresses.retain(|a| !is_loopback(a));
        let first = self.payload.addresses.first()?;
        if self.payload.addresses.len() != before && is_loopback(&self.server) {
            self.server = server_name(first);
        }
        Some(self)
    }
}

/// Whether `address` (`host:port`, or a bare host) names this device
/// itself: a host in 127.0.0.0/8, `::1` (bracketed or not), or
/// `localhost` in any case, with or without a trailing dot.
pub fn is_loopback(address: &str) -> bool {
    let address = address.trim();
    let host = if let Some(rest) = address.strip_prefix('[') {
        rest.split(']').next().unwrap_or(rest)
    } else {
        match address.rsplit_once(':') {
            // A bare IPv6 address has more than one colon.
            Some((host, port)) if !host.contains(':') && port.parse::<u16>().is_ok() => host,
            _ => address,
        }
    };
    let host = host.strip_suffix('.').unwrap_or(host);
    match host.parse::<std::net::IpAddr>() {
        Ok(ip) => ip.is_loopback(),
        Err(_) => host.eq_ignore_ascii_case("localhost"),
    }
}

/// `m4` for `m4.tail1a2b3c.ts.net:7347`; `127.0.0.1` for `127.0.0.1:7347`.
fn server_name(address: &str) -> String {
    let host = match address.rsplit_once(':') {
        Some((host, port)) if port.parse::<u16>().is_ok() => host,
        _ => address,
    };
    let host = host.trim_start_matches('[').trim_end_matches(']');
    if host.parse::<std::net::IpAddr>().is_ok() {
        return host.to_string();
    }
    host.split('.').next().unwrap_or(host).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use libhardline_proto::OFFER_LEN;

    fn flankr() -> Profile {
        Profile::builder().url_scheme("flankr").build().unwrap()
    }

    fn hltest() -> Profile {
        Profile::builder().url_scheme("hltest").build().unwrap()
    }

    fn payload(addresses: &[&str]) -> PairingPayload {
        PairingPayload {
            server_key: [3; 32],
            addresses: addresses.iter().map(|a| a.to_string()).collect(),
            offer: Some([5; OFFER_LEN]),
        }
    }

    #[test]
    fn both_forms_name_the_same_server() {
        for profile in [flankr(), hltest()] {
            let p = payload(&["m4.tail1a2b3c.ts.net:7347", "127.0.0.1:7347"]);
            let url = p.url(&profile).unwrap();
            let string = p.encode(&profile).unwrap();
            for input in [url, string] {
                let read = read(&profile, &format!("  {input}\n")).unwrap();
                assert_eq!(read.payload, p);
                assert_eq!(read.server, "m4");
            }
        }
    }

    #[test]
    fn the_flankr_forms_are_todays() {
        let url = payload(&["m4.ts.net:7347"]).url(&flankr()).unwrap();
        assert!(
            url.starts_with("flankr://m4.ts.net:7347/pair#flankr1"),
            "{url}"
        );
        assert_eq!(read(&flankr(), &url).unwrap().server, "m4");
        let url = payload(&["box.example.test:7347"]).url(&hltest()).unwrap();
        assert!(url.starts_with("hltest://box.example.test:7347/pair#hltest1"));
    }

    #[test]
    fn another_profiles_link_is_refused() {
        let url = payload(&["box.example.test:7347"]).url(&hltest()).unwrap();
        assert!(read(&flankr(), &url).is_err());
        let string = payload(&["box.example.test:7347"])
            .encode(&flankr())
            .unwrap();
        assert!(read(&hltest(), &string).is_err());
    }

    #[test]
    fn the_name_follows_the_url_host_or_the_first_address() {
        let profile = flankr();
        let p = payload(&["127.0.0.1:7347", "box.example.com:7347"]);
        // The URL prefers the remote address; the bare string has only the
        // first one.
        let url = p.url(&profile).unwrap();
        assert_eq!(read(&profile, &url).unwrap().server, "box");
        let string = p.encode(&profile).unwrap();
        assert_eq!(read(&profile, &string).unwrap().server, "127.0.0.1");
        assert_eq!(server_name("[::1]:7347"), "::1");
        assert_eq!(server_name("mini"), "mini");
    }

    #[test]
    fn bad_inputs_are_refused() {
        let profile = flankr();
        let p = payload(&["m4.ts.net:7347"]);
        // Something else, a data URL (read by the app, not here), and a
        // broken checksum.
        assert!(read(&profile, "https://example.com/").is_err());
        assert!(read(&profile, "data:image/png;base64,AAAA").is_err());
        let mut string = p.encode(&profile).unwrap();
        let last = string.pop().unwrap();
        string.push(if last == '2' { '3' } else { '2' });
        assert!(read(&profile, &string).unwrap_err().contains("checksum"));
        // No addresses.
        let empty = payload(&[]).encode(&profile).unwrap();
        assert_eq!(
            read(&profile, &empty).unwrap_err(),
            "the pairing string has no addresses"
        );
    }

    #[test]
    fn loopback_addresses_are_known() {
        for a in [
            "127.0.0.1:7347",
            "127.8.9.10:1",
            "[::1]:7347",
            "::1",
            "localhost:7347",
            "LocalHost.:7347",
            "127.0.0.1",
        ] {
            assert!(is_loopback(a), "{a}");
        }
        for a in [
            "m4.ts.net:7347",
            "100.64.0.1:7347",
            "[fe80::1]:7347",
            "128.0.0.1:7347",
            "localhost.example.com:7347",
            "0.0.0.0:7347",
        ] {
            assert!(!is_loopback(a), "{a}");
        }
    }

    #[test]
    fn a_link_drops_its_loopback_addresses() {
        let profile = flankr();
        // Only loopback: nothing left.
        let p = payload(&["127.0.0.1:7347", "[::1]:7347"]);
        let url = p.url(&profile).unwrap();
        assert_eq!(read(&profile, &url).unwrap().without_loopback(), None);
        // Mixed: the rest in order, the name from the first left.
        let p = payload(&["127.0.0.1:7347", "box.example.com:7347", "[::1]:7347"]);
        let read_back = read(&profile, &p.encode(&profile).unwrap()).unwrap();
        assert_eq!(read_back.server, "127.0.0.1");
        let kept = read_back.without_loopback().unwrap();
        assert_eq!(kept.payload.addresses, ["box.example.com:7347"]);
        assert_eq!(kept.server, "box");
        // No loopback: unchanged.
        let url = payload(&["m4.ts.net:7347"]).url(&profile).unwrap();
        let p = read(&profile, &url).unwrap();
        assert_eq!(p.clone().without_loopback(), Some(p));
    }
}
