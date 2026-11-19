//! Static keys: the local key a handshake uses, which does its own
//! Diffie-Hellman so its private half can stay where it is kept.

use std::fmt;
use std::sync::Arc;

use libhardline_proto::{KEY_LEN, RECONNECT_PATTERN};
use snow::params::DHChoice;
use snow::resolvers::{CryptoResolver, DefaultResolver};

use crate::error::LinkError;
use crate::vault::{KeyVault, NoiseKey, VaultError, with_key};

/// A static X25519 key that does the Diffie-Hellman itself, so its private
/// key can stay where it is kept: a platform key store, a [`KeyVault`]
/// (through [`VaultStaticKey`]), or memory ([`StaticKeypair`],
/// [`NoiseSecret`](crate::NoiseSecret)). The handshakes take one for the
/// local key.
///
/// Every [`NoiseKey`] that is `Send + Sync + 'static` is a `StaticKey`.
pub trait StaticKey: Send + Sync + 'static {
    /// The public key.
    fn public(&self) -> [u8; KEY_LEN];
    /// X25519 of the private key with `peer`, or `None` if the key could not
    /// be used (for example, a store that is locked). A handshake given
    /// `None` fails with [`LinkError::Noise`].
    fn dh(&self, peer: &[u8; KEY_LEN]) -> Option<[u8; KEY_LEN]>;
}

impl<K: NoiseKey + Send + Sync + 'static> StaticKey for K {
    fn public(&self) -> [u8; KEY_LEN] {
        NoiseKey::public(self)
    }

    fn dh(&self, peer: &[u8; KEY_LEN]) -> Option<[u8; KEY_LEN]> {
        NoiseKey::dh(self, peer)
    }
}

impl<K: StaticKey + ?Sized> StaticKey for Arc<K> {
    fn public(&self) -> [u8; KEY_LEN] {
        (**self).public()
    }

    fn dh(&self, peer: &[u8; KEY_LEN]) -> Option<[u8; KEY_LEN]> {
        (**self).dh(peer)
    }
}

/// An X25519 static key pair held in memory. `Debug` does not print the
/// private key.
#[derive(Clone, PartialEq, Eq)]
pub struct StaticKeypair {
    /// The private key.
    pub private: [u8; KEY_LEN],
    /// The public key.
    pub public: [u8; KEY_LEN],
}

impl StaticKeypair {
    /// The key pair for a stored private key.
    pub fn from_private(private: [u8; KEY_LEN]) -> Result<Self, LinkError> {
        Ok(StaticKeypair {
            public: public_key(&private)?,
            private,
        })
    }
}

impl fmt::Debug for StaticKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StaticKeypair")
            .field("private", &"<redacted>")
            .field("public", &self.public)
            .finish()
    }
}

impl NoiseKey for StaticKeypair {
    fn public(&self) -> [u8; KEY_LEN] {
        self.public
    }

    fn dh(&self, peer: &[u8; KEY_LEN]) -> Option<[u8; KEY_LEN]> {
        let mut dh = DefaultResolver.resolve_dh(&DHChoice::Curve25519)?;
        dh.set(&self.private);
        let mut out = [0u8; KEY_LEN];
        dh.dh(peer, &mut out).ok()?;
        Some(out)
    }
}

/// A new random X25519 static key pair.
pub fn generate_keypair() -> Result<StaticKeypair, LinkError> {
    let params = RECONNECT_PATTERN.parse()?;
    let kp = snow::Builder::new(params).generate_keypair()?;
    Ok(StaticKeypair {
        private: to_key(&kp.private)?,
        public: to_key(&kp.public)?,
    })
}

/// The X25519 public key of a private key.
pub fn public_key(private: &[u8; KEY_LEN]) -> Result<[u8; KEY_LEN], LinkError> {
    let mut dh = DefaultResolver
        .resolve_dh(&DHChoice::Curve25519)
        .ok_or(snow::Error::Init(snow::error::InitStage::GetDhImpl))?;
    dh.set(private);
    to_key(dh.pubkey())
}

pub(crate) fn to_key(bytes: &[u8]) -> Result<[u8; KEY_LEN], LinkError> {
    bytes
        .try_into()
        .map_err(|_| LinkError::from(snow::Error::Input))
}

/// The static key under `name` in a [`KeyVault`]: the public key read
/// once, and each Diffie-Hellman borrowing the private key through
/// [`with_key`] for that call only. A vault error during a handshake is
/// `None` from [`dh`](StaticKey::dh), which fails the handshake.
#[derive(Clone)]
pub struct VaultStaticKey {
    vault: Arc<dyn KeyVault>,
    name: String,
    public: [u8; KEY_LEN],
}

impl VaultStaticKey {
    /// The key under `name`, reading its public key from the vault.
    pub fn new(vault: Arc<dyn KeyVault>, name: &str) -> Result<Self, VaultError> {
        let public = vault.public(name)?;
        Ok(Self::with_public(vault, name, public))
    }

    /// The key under `name` whose public key is already known (for
    /// example, as [`KeyVault::generate`] returned it).
    pub fn with_public(vault: Arc<dyn KeyVault>, name: &str, public: [u8; KEY_LEN]) -> Self {
        VaultStaticKey {
            vault,
            name: name.to_string(),
            public,
        }
    }

    /// The key's name in its vault.
    pub fn name(&self) -> &str {
        &self.name
    }
}

impl fmt::Debug for VaultStaticKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultStaticKey")
            .field("name", &self.name)
            .field("public", &self.public)
            .finish_non_exhaustive()
    }
}

impl NoiseKey for VaultStaticKey {
    fn public(&self) -> [u8; KEY_LEN] {
        self.public
    }

    fn dh(&self, peer: &[u8; KEY_LEN]) -> Option<[u8; KEY_LEN]> {
        with_key(&*self.vault, &self.name, |key| key.dh(peer))
            .ok()
            .flatten()
    }
}
