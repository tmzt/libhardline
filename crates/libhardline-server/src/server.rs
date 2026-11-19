//! The server: its profile, its static key, its authorized-keys file and
//! how its pairing offers choose addresses.
//!
//! [`Server::builder`] only configures; [`ServerBuilder::build`] reads (or
//! creates) the key file, the one file I/O it does. The server is then
//! a holder of configuration and a maker of [`Offer`]s: listening,
//! accepting connections and driving them are the adapters'
//! (libhardline-tokio), which pass [`Server::static_key`] to
//! [`libhardline_core::Incoming::accept`] and answer each connection's
//! `Event::Authorize` with [`Server::authorize`].

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use libhardline_core::proto::{KEY_LEN, Profile};
use libhardline_core::{NoiseSecret, StaticKey, generate_offer};

use crate::addresses::{AddressPolicy, OnlyThisMachine, VpnOffer};
use crate::auth::{self, AuthEntry, AuthFile};
use crate::keyfile;
use crate::machine::Machine;
use crate::pair_mode::{Offer, OfferParts, PAIR_TIMEOUT_MAX_SECS};

/// Why [`ServerBuilder::build`] or [`Server::offer_pairing`] failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerError {
    /// A required setting was not given: `profile`, `key_file`,
    /// `authorized_keys`, `auth_header` or `addresses`.
    Missing(&'static str),
    /// The authorized-keys header is not comment lines, each starting with
    /// `#` and ending with a newline.
    BadHeader,
    /// The key file could not be read or created, or others may read it.
    KeyFile(String),
    /// An offer's timeout is under 1 second or over
    /// [`PAIR_TIMEOUT_MAX_SECS`].
    BadTimeout(Duration),
    /// No random offer could be made.
    Offer(String),
}

impl fmt::Display for ServerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ServerError::Missing(what) => write!(f, "the server needs {what}"),
            ServerError::BadHeader => f.write_str(
                "the authorized-keys header must be comment lines, each starting with '#' and ending with a newline",
            ),
            ServerError::KeyFile(e) => f.write_str(e),
            ServerError::BadTimeout(timeout) => write!(
                f,
                "a pairing offer lasts 1 to {PAIR_TIMEOUT_MAX_SECS} seconds, not {timeout:?}"
            ),
            ServerError::Offer(e) => write!(f, "pairing offer: {e}"),
        }
    }
}

impl std::error::Error for ServerError {}

/// Whether `header` is comment lines, each starting with `#` and ending
/// with a newline.
fn valid_header(header: &str) -> bool {
    !header.is_empty()
        && header.ends_with('\n')
        && header.split_terminator('\n').all(|l| l.starts_with('#'))
}

/// Configures a [`Server`]; see [`Server::builder`].
#[derive(Default)]
pub struct ServerBuilder {
    profile: Option<Profile>,
    key_file: Option<PathBuf>,
    authorized_keys: Option<PathBuf>,
    auth_header: Option<String>,
    addresses: Option<AddressPolicy>,
    #[cfg(feature = "vpn")]
    vpn: Option<libhardline_vpn::Vpn>,
}

impl ServerBuilder {
    /// The app's profile. Required.
    pub fn profile(mut self, profile: Profile) -> Self {
        self.profile = Some(profile);
        self
    }

    /// The static key's file: base64, mode 0600, made (with its directory,
    /// 0700) when missing. Required.
    pub fn key_file(mut self, path: impl Into<PathBuf>) -> Self {
        self.key_file = Some(path.into());
        self
    }

    /// The authorized-keys file ([`crate::auth`]). Required.
    pub fn authorized_keys(mut self, path: impl Into<PathBuf>) -> Self {
        self.authorized_keys = Some(path.into());
        self
    }

    /// The comment lines the authorized-keys file starts with when it is
    /// created or rewritten, each starting with `#` and ending with a
    /// newline. Required.
    pub fn auth_header(mut self, header: &str) -> Self {
        self.auth_header = Some(header.to_string());
        self
    }

    /// How pairing offers choose their addresses. Required.
    pub fn addresses(mut self, policy: AddressPolicy) -> Self {
        self.addresses = Some(policy);
        self
    }

    /// The VPN that makes the server reachable from elsewhere, built (with
    /// its service prefix) by [`libhardline_vpn::Vpn::builder`]. Optional.
    #[cfg(feature = "vpn")]
    pub fn vpn(mut self, vpn: libhardline_vpn::Vpn) -> Self {
        self.vpn = Some(vpn);
        self
    }

    /// The server: reads the key file, creating it when it is missing. A
    /// key file others may read, or that another user owns, is refused.
    pub fn build(self) -> Result<Server, ServerError> {
        let profile = self.profile.ok_or(ServerError::Missing("a profile"))?;
        let key_file = self.key_file.ok_or(ServerError::Missing("a key file"))?;
        let auth_path = self
            .authorized_keys
            .ok_or(ServerError::Missing("an authorized-keys file"))?;
        let auth_header = self
            .auth_header
            .ok_or(ServerError::Missing("an authorized-keys header"))?;
        if !valid_header(&auth_header) {
            return Err(ServerError::BadHeader);
        }
        let addresses = self
            .addresses
            .ok_or(ServerError::Missing("an address policy"))?;
        let key = keyfile::load_or_create(&key_file).map_err(ServerError::KeyFile)?;
        let public = libhardline_core::NoiseKey::public(&key);
        Ok(Server {
            profile,
            key: Arc::new(key),
            public,
            auth_path,
            auth_header,
            addresses,
            #[cfg(feature = "vpn")]
            vpn: self.vpn,
        })
    }
}

/// A pairing server's configuration and static key. [`ServerBuilder::build`]
/// reads or creates the key file; listening and driving connections are
/// the adapters'.
pub struct Server {
    profile: Profile,
    key: Arc<NoiseSecret>,
    public: [u8; KEY_LEN],
    auth_path: PathBuf,
    auth_header: String,
    addresses: AddressPolicy,
    #[cfg(feature = "vpn")]
    vpn: Option<libhardline_vpn::Vpn>,
}

impl fmt::Debug for Server {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Server")
            .field("public", &self.public)
            .field("auth_path", &self.auth_path)
            .field("addresses", &self.addresses)
            .finish_non_exhaustive()
    }
}

impl Server {
    /// A builder with nothing set.
    pub fn builder() -> ServerBuilder {
        ServerBuilder::default()
    }

    /// The app's profile.
    pub fn profile(&self) -> &Profile {
        &self.profile
    }

    /// The server's static public key.
    pub fn public_key(&self) -> [u8; KEY_LEN] {
        self.public
    }

    /// The server's static key, for
    /// [`Incoming::accept`](libhardline_core::Incoming::accept) and
    /// [`Connection::server`](libhardline_core::Connection::server).
    pub fn static_key(&self) -> Arc<dyn StaticKey> {
        self.key.clone()
    }

    /// The authorized-keys file's path.
    pub fn authorized_keys_path(&self) -> &Path {
        &self.auth_path
    }

    /// The authorized-keys file's header.
    pub fn auth_header(&self) -> &str {
        &self.auth_header
    }

    /// The address policy.
    pub fn address_policy(&self) -> &AddressPolicy {
        &self.addresses
    }

    /// The VPN, if one was set.
    #[cfg(feature = "vpn")]
    pub fn vpn(&self) -> Option<&libhardline_vpn::Vpn> {
        self.vpn.as_ref()
    }

    /// The paired clients, as the authorized-keys file says now.
    pub fn authorized(&self) -> Result<AuthFile, String> {
        AuthFile::load(&self.auth_path)
    }

    /// The entry authorizing the client key `peer`, read from the
    /// authorized-keys file now, so editing the file takes effect at the
    /// next connection. A file that cannot be read (logged) authorizes
    /// nobody.
    pub fn authorize(&self, peer: &[u8; KEY_LEN]) -> Option<AuthEntry> {
        match self.authorized() {
            Ok(file) => file.find_key(peer).cloned(),
            Err(e) => {
                log::error!("authorized keys: {e}");
                None
            }
        }
    }

    /// Removes the entry with the key `key` from the authorized-keys file.
    /// Returns it, or `None` when no entry has the key. Closing the
    /// connections it has open is the caller's.
    pub fn revoke(&self, key: &[u8; KEY_LEN]) -> Result<Option<AuthEntry>, String> {
        auth::remove(&self.auth_path, &self.auth_header, key)
    }

    /// The addresses a pairing offer carries now, by the server's
    /// [`AddressPolicy`]; see [`AddressPolicy::offer`].
    pub fn offer_addresses(
        &self,
        bound: &[String],
        vpn: VpnOffer<'_>,
        machine: &dyn Machine,
    ) -> Result<Vec<String>, OnlyThisMachine> {
        self.addresses.offer(bound, vpn, machine)
    }

    /// A new pairing run at `now`: a fresh random offer lasting `timeout`
    /// (1 to [`PAIR_TIMEOUT_MAX_SECS`] seconds), whose link carries
    /// `addresses` (from [`offer_addresses`](Self::offer_addresses)).
    /// The caller keeps at most one open and [`Offer::close`]s the last
    /// when it makes a new one.
    pub fn offer_pairing(
        &self,
        timeout: Duration,
        addresses: Vec<String>,
        now: Instant,
    ) -> Result<Offer, ServerError> {
        if timeout < Duration::from_secs(1)
            || timeout > Duration::from_secs(u64::from(PAIR_TIMEOUT_MAX_SECS))
        {
            return Err(ServerError::BadTimeout(timeout));
        }
        let offer = generate_offer().map_err(|e| ServerError::Offer(e.to_string()))?;
        log::info!("Pair mode for {} s", timeout.as_secs());
        Ok(Offer::new(
            OfferParts {
                profile: self.profile.clone(),
                server_key: self.public,
                offer,
                addresses,
                auth_path: self.auth_path.clone(),
                auth_header: self.auth_header.clone(),
            },
            timeout,
            now,
        ))
    }
}
