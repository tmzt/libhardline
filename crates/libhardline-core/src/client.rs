//! [`Client`]: the device side's configuration, with no I/O. It makes the
//! state machines an adapter drives: a [`Connection`] to a paired server
//! and a [`PairRequest`] to a server whose pairing link it was given.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use libhardline_proto::{DeviceCode, KEY_LEN, PairingPayload, Profile};

use crate::connection::Connection;
use crate::error::LinkError;
use crate::keys::VaultStaticKey;
use crate::pair::PairRequest;
use crate::vault::{BlobStore, KeyVault};

/// How long an adapter gives each address to connect and finish the
/// handshake, unless [`ClientBuilder::connect_timeout`] says otherwise.
pub const CONNECT_TIMEOUT_DEFAULT: Duration = Duration::from_secs(10);

/// The device side of libhardline: its [`Profile`], the vault that holds
/// its keys, the blob store beside it, its name, and how long to give each
/// address. It does no I/O: [`connect`](Self::connect) and
/// [`pair`](Self::pair) return state machines with an address plan, which
/// an adapter (libhardline-tokio, libhardline-async) drives.
#[derive(Clone)]
pub struct Client {
    profile: Profile,
    vault: Arc<dyn KeyVault>,
    blobs: Arc<dyn BlobStore>,
    device_name: Option<String>,
    connect_timeout: Duration,
}

/// Builds a [`Client`]; see [`Client::builder`].
#[derive(Default)]
pub struct ClientBuilder {
    profile: Option<Profile>,
    vault: Option<Arc<dyn KeyVault>>,
    blobs: Option<Arc<dyn BlobStore>>,
    device_name: Option<String>,
    connect_timeout: Option<Duration>,
}

/// Why [`ClientBuilder::build`] refused.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ClientError {
    /// No [`profile`](ClientBuilder::profile).
    NoProfile,
    /// No [`vault`](ClientBuilder::vault).
    NoVault,
    /// No [`blobs`](ClientBuilder::blobs).
    NoBlobs,
    /// A device name that is not 1 to 32 ASCII letters, digits, `-`, `_`
    /// or `.`.
    BadDeviceName,
}

impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ClientError::NoProfile => f.write_str("the client has no profile"),
            ClientError::NoVault => f.write_str("the client has no key vault"),
            ClientError::NoBlobs => f.write_str("the client has no blob store"),
            ClientError::BadDeviceName => {
                f.write_str("the device name is not 1 to 32 ASCII letters, digits, '-', '_' or '.'")
            }
        }
    }
}

impl std::error::Error for ClientError {}

impl Client {
    /// A builder with nothing set. The profile, the vault and the blob
    /// store are required; the device name is needed only to pair.
    pub fn builder() -> ClientBuilder {
        ClientBuilder::default()
    }

    /// The profile.
    pub fn profile(&self) -> &Profile {
        &self.profile
    }

    /// The vault that holds the device's keys.
    pub fn vault(&self) -> &Arc<dyn KeyVault> {
        &self.vault
    }

    /// The blob store beside the vault (the remotes list).
    pub fn blobs(&self) -> &Arc<dyn BlobStore> {
        &self.blobs
    }

    /// The name the device gives in a pairing request.
    pub fn device_name(&self) -> Option<&str> {
        self.device_name.as_deref()
    }

    /// How long the adapter gives each address to connect and finish its
    /// handshake before reporting it with
    /// `handle_dialed(address, Err(ErrorKind::TimedOut))`.
    pub fn connect_timeout(&self) -> Duration {
        self.connect_timeout
    }

    /// A connection to the paired server whose key is `server_key`, at
    /// `addresses` (`host:port`, in order), with the device's key named
    /// `key_name` in the vault, carrying `first` in the handshake: a
    /// [`Connection::dial`]. A key the vault cannot read is
    /// [`LinkError::Vault`].
    pub fn connect(
        &self,
        server_key: &[u8; KEY_LEN],
        addresses: &[String],
        key_name: &str,
        first: Option<&[u8]>,
    ) -> Result<Connection, LinkError> {
        let key = VaultStaticKey::new(self.vault.clone(), key_name)?;
        Connection::dial(&self.profile, key, server_key, addresses, first)
    }

    /// A pairing request to the server of a pairing link's `payload`, at
    /// its addresses, for the device's new key `device_key` (`D`, which the
    /// caller made in the vault, for example with
    /// [`KeyVault::generate`]): a [`PairRequest::dial`]. With no device
    /// name, or a link with no offer, it is [`LinkError::CannotPair`].
    pub fn pair(
        &self,
        payload: &PairingPayload,
        device_key: &[u8; KEY_LEN],
    ) -> Result<PairRequest, LinkError> {
        let name = self.device_name.as_deref().ok_or(LinkError::CannotPair)?;
        PairRequest::dial(&self.profile, payload, device_key, name)
    }
}

impl ClientBuilder {
    /// The profile: the names this app puts on the wire. Required.
    pub fn profile(mut self, profile: Profile) -> Self {
        self.profile = Some(profile);
        self
    }

    /// The vault that holds the device's keys. Required.
    pub fn vault(mut self, vault: Arc<dyn KeyVault>) -> Self {
        self.vault = Some(vault);
        self
    }

    /// The blob store beside the vault. Required.
    pub fn blobs(mut self, blobs: Arc<dyn BlobStore>) -> Self {
        self.blobs = Some(blobs);
        self
    }

    /// The name shown on the server's prompt: 1 to
    /// [`DEVICE_NAME_MAX`](libhardline_proto::DEVICE_NAME_MAX) ASCII
    /// letters, digits, `-`, `_` or `.`. Needed to pair.
    pub fn device_name(mut self, name: &str) -> Self {
        self.device_name = Some(name.to_string());
        self
    }

    /// How long the adapter gives each address; [`CONNECT_TIMEOUT_DEFAULT`]
    /// unless set.
    pub fn connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = Some(timeout);
        self
    }

    /// The client: a state holder, no I/O.
    pub fn build(self) -> Result<Client, ClientError> {
        if let Some(name) = &self.device_name
            && !DeviceCode::valid_name(name)
        {
            return Err(ClientError::BadDeviceName);
        }
        Ok(Client {
            profile: self.profile.ok_or(ClientError::NoProfile)?,
            vault: self.vault.ok_or(ClientError::NoVault)?,
            blobs: self.blobs.ok_or(ClientError::NoBlobs)?,
            device_name: self.device_name,
            connect_timeout: self.connect_timeout.unwrap_or(CONNECT_TIMEOUT_DEFAULT),
        })
    }
}
