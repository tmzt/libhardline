//! The machine this runs on, as libhardline-server's [`Machine`]: its
//! network name and its interface addresses, for a pairing offer with no
//! VPN. Moved from flankr's `src/server/link/machine.rs`, unchanged.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use libhardline_server::machine::{Machine, usable, valid_host};

/// The machine this runs on. On macOS its name is `<LocalHostName>.local`
/// (`/usr/sbin/scutil --get LocalHostName`), elsewhere `gethostname`'s;
/// its addresses are `getifaddrs`'s that are up, not loopback and
/// [`usable`].
#[derive(Debug, Default, Clone, Copy)]
pub struct ThisMachine;

impl Machine for ThisMachine {
    fn host_name(&self) -> Option<String> {
        if cfg!(target_os = "macos") {
            let out = std::process::Command::new("/usr/sbin/scutil")
                .args(["--get", "LocalHostName"])
                .stdin(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .output()
                .ok()?;
            let name = String::from_utf8_lossy(&out.stdout).trim().to_string();
            (out.status.success() && valid_host(&name)).then(|| format!("{name}.local"))
        } else {
            let mut buf = [0u8; 256];
            // SAFETY: `buf` is valid for its length; gethostname writes at
            // most that and we stop at the first NUL.
            let rc = unsafe { libc::gethostname(buf.as_mut_ptr().cast(), buf.len()) };
            if rc != 0 {
                return None;
            }
            let end = buf.iter().position(|b| *b == 0).unwrap_or(buf.len());
            let name = String::from_utf8_lossy(&buf[..end]).trim().to_string();
            valid_host(&name).then_some(name)
        }
    }

    fn interface_addresses(&self) -> Vec<IpAddr> {
        let mut out = Vec::new();
        let mut list: *mut libc::ifaddrs = std::ptr::null_mut();
        // SAFETY: getifaddrs fills `list` with a linked list we only read,
        // then free with freeifaddrs.
        if unsafe { libc::getifaddrs(&mut list) } != 0 {
            return out;
        }
        let mut cur = list;
        while !cur.is_null() {
            // SAFETY: `cur` is a node of the list getifaddrs gave.
            let ifa = unsafe { &*cur };
            cur = ifa.ifa_next;
            let flags = ifa.ifa_flags;
            if flags & (libc::IFF_UP as u32) == 0 || flags & (libc::IFF_LOOPBACK as u32) != 0 {
                continue;
            }
            if ifa.ifa_addr.is_null() {
                continue;
            }
            // SAFETY: a non-null `ifa_addr` points at a sockaddr whose
            // family says which struct it is.
            let family = i32::from(unsafe { (*ifa.ifa_addr).sa_family });
            let ip = if family == libc::AF_INET {
                // SAFETY: AF_INET: a sockaddr_in.
                let sin = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in) };
                IpAddr::V4(Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr)))
            } else if family == libc::AF_INET6 {
                // SAFETY: AF_INET6: a sockaddr_in6.
                let sin6 = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in6) };
                IpAddr::V6(Ipv6Addr::from(sin6.sin6_addr.s6_addr))
            } else {
                continue;
            };
            if usable(&ip) && !out.contains(&ip) {
                out.push(ip);
            }
        }
        // SAFETY: the list getifaddrs gave, freed once.
        unsafe { libc::freeifaddrs(list) };
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Whatever this machine is, asking does not panic, and what comes
    /// back is what the trait promises.
    #[test]
    fn this_machine_answers() {
        let machine = ThisMachine;
        if let Some(name) = machine.host_name() {
            let bare = name.strip_suffix(".local").unwrap_or(&name);
            assert!(valid_host(bare), "{name}");
            if cfg!(target_os = "macos") {
                assert!(name.ends_with(".local"), "{name}");
            }
        }
        let addresses = machine.interface_addresses();
        for (i, ip) in addresses.iter().enumerate() {
            assert!(usable(ip), "{ip}");
            assert!(!addresses[..i].contains(ip), "{ip} twice");
        }
    }
}
