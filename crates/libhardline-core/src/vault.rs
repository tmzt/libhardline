//! The key-vault traits: where an app keeps its private keys and the small
//! blobs beside them, lent to a handshake for one call at a time.
//!
//! The shape is that of a platform key store's `generate`, `public`,
//! `with_key` and `delete`: the private key never leaves the vault, and code
//! that needs it is handed a [`NoiseKey`] for the length of one closure.
//! These traits are synchronous by design: a handshake asks for one
//! Diffie-Hellman per call to [`KeyVault::with_secret`], and
//! [`NoiseSecret::generate`] reads the OS random source.
//!
//! [`NoiseSecret`] is the key type for vaults that store bytes (a file, a
//! sealed blob); [`MemoryVault`] keeps keys and blobs in memory, for tests.

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use curve25519_dalek::montgomery::MontgomeryPoint;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// The longest vault name, in bytes.
pub const MAX_NAME_LEN: usize = 64;

/// What a handshake needs from a key: its public half and one
/// Diffie-Hellman.
pub trait NoiseKey {
    /// The X25519 public key.
    fn public(&self) -> [u8; 32];
    /// X25519 of the private key with `peer`, or `None` when the result is
    /// all zero (a low-order peer key) or the key cannot be used.
    fn dh(&self, peer: &[u8; 32]) -> Option<[u8; 32]>;
}

/// Lends keys by name, for one call each. Names are checked with
/// [`check_name`].
pub trait KeyVault: Send + Sync + 'static {
    /// A new random key under `name`, replacing any; returns its public
    /// key.
    fn generate(&self, name: &str) -> Result<[u8; 32], VaultError>;
    /// The public key of the key under `name`.
    fn public(&self, name: &str) -> Result<[u8; 32], VaultError>;
    /// Runs `f` once with the key under `name`, for this call only. Object
    /// safe, so `f` is `&mut dyn FnMut`; [`with_key`] wraps it in the
    /// `FnOnce` form that returns a value.
    fn with_secret(&self, name: &str, f: &mut dyn FnMut(&dyn NoiseKey)) -> Result<(), VaultError>;
    /// Deletes the key under `name`; `false` if there was none.
    fn delete(&self, name: &str) -> Result<bool, VaultError>;
}

/// Lends the key under `name` to `f` and returns what `f` returns. The key
/// is borrowed for the call only; `f` cannot keep it:
///
/// ```compile_fail
/// use libhardline_core::vault::{with_key, KeyVault, MemoryVault, NoiseKey};
///
/// let vault = MemoryVault::new();
/// vault.generate("key").unwrap();
/// let mut kept: Option<&dyn NoiseKey> = None;
/// with_key(&vault, "key", |key| kept = Some(key)).unwrap();
/// ```
pub fn with_key<R>(
    vault: &dyn KeyVault,
    name: &str,
    f: impl FnOnce(&dyn NoiseKey) -> R,
) -> Result<R, VaultError> {
    let mut f = Some(f);
    let mut out = None;
    vault.with_secret(name, &mut |key| {
        if let Some(f) = f.take() {
            out = Some(f(key));
        }
    })?;
    out.ok_or_else(|| VaultError::Platform("the vault did not lend the key".to_string()))
}

/// Small non-secret blobs (the remotes list) in the same sandbox as the
/// keys. Names are checked with [`check_name`].
pub trait BlobStore: Send + Sync + 'static {
    /// The blob under `name`, or `None` if there is none.
    fn get(&self, name: &str) -> Result<Option<Vec<u8>>, VaultError>;
    /// Stores `bytes` under `name`, replacing any.
    fn put(&self, name: &str, bytes: &[u8]) -> Result<(), VaultError>;
    /// Deletes the blob under `name`; `false` if there was none.
    fn delete(&self, name: &str) -> Result<bool, VaultError>;
}

/// Why a vault or blob store call failed: one variant for each of a
/// platform key store's errors.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum VaultError {
    /// Not 1 to 64 of `[A-Za-z0-9._-]`, or starts with `.`.
    InvalidName,
    /// No key under that name.
    NotFound,
    /// Stored as a kind the vault does not accept; the stored kind.
    WrongKind(String),
    /// Malformed, failed to decrypt, or refused when read.
    Corrupt(String),
    /// The device is locked and the key needs it unlocked.
    DeviceLocked,
    /// The key must be unlocked by the app first.
    Locked,
    /// Flags the vault does not enforce, or unknown bits; the flags byte.
    UnsupportedFlags(u8),
    /// The platform (or the file system) failed.
    Platform(String),
}

impl fmt::Display for VaultError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidName => write!(
                f,
                "vault: names are 1 to {MAX_NAME_LEN} of [A-Za-z0-9._-], not starting with '.'"
            ),
            Self::NotFound => write!(f, "vault: no such key"),
            Self::WrongKind(kind) => write!(f, "vault: stored as {kind:?}"),
            Self::Corrupt(detail) => write!(f, "vault: corrupt: {detail}"),
            Self::DeviceLocked => write!(f, "vault: the device is locked"),
            Self::Locked => write!(f, "vault: the key is locked"),
            Self::UnsupportedFlags(flags) => write!(f, "vault: unsupported flags {flags:#010b}"),
            Self::Platform(detail) => write!(f, "vault: {detail}"),
        }
    }
}

impl std::error::Error for VaultError {}

/// Checks a key or blob name: 1 to [`MAX_NAME_LEN`] of `[A-Za-z0-9._-]`,
/// not starting with `.`.
pub fn check_name(name: &str) -> Result<(), VaultError> {
    let ok = (1..=MAX_NAME_LEN).contains(&name.len())
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'));
    if ok {
        Ok(())
    } else {
        Err(VaultError::InvalidName)
    }
}

/// An X25519 private key for vaults that store bytes: a heap box, so moves
/// leave no copies, cleared on drop. Implements [`NoiseKey`].
pub struct NoiseSecret(Box<[u8; 32]>);

impl NoiseSecret {
    /// A new random key from the OS random source.
    pub fn generate() -> Result<Self, VaultError> {
        let mut key = Box::new([0u8; 32]);
        getrandom::getrandom(&mut key[..])
            .map_err(|e| VaultError::Platform(format!("the OS random source: {e}")))?;
        Ok(Self(key))
    }

    /// For vaults that store bytes: the key from its 32 stored bytes,
    /// copied straight into the heap box. The caller clears its own copy
    /// (for example by holding it in a `Zeroizing`).
    pub fn from_slice(bytes: &[u8]) -> Result<Self, VaultError> {
        if bytes.len() != 32 {
            return Err(VaultError::Corrupt(format!(
                "a Noise key is 32 bytes, not {}",
                bytes.len()
            )));
        }
        let mut key = Box::new([0u8; 32]);
        key.copy_from_slice(bytes);
        Ok(Self(key))
    }

    /// For vaults that store bytes: the private key, to be written to the
    /// vault's storage and nowhere else.
    pub fn expose_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl NoiseKey for NoiseSecret {
    fn public(&self) -> [u8; 32] {
        MontgomeryPoint::mul_base_clamped(*self.0).to_bytes()
    }

    fn dh(&self, peer: &[u8; 32]) -> Option<[u8; 32]> {
        let shared = MontgomeryPoint(*peer).mul_clamped(*self.0).to_bytes();
        (shared != [0u8; 32]).then_some(shared)
    }
}

impl Drop for NoiseSecret {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl ZeroizeOnDrop for NoiseSecret {}

impl fmt::Debug for NoiseSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("NoiseSecret").field(&"<redacted>").finish()
    }
}

/// Keys and blobs in memory, for tests. Implements [`KeyVault`] and
/// [`BlobStore`]; since both have a `delete`, call it as
/// `KeyVault::delete(&vault, name)` or `BlobStore::delete(&vault, name)`.
#[derive(Default)]
pub struct MemoryVault {
    keys: Mutex<HashMap<String, Arc<NoiseSecret>>>,
    blobs: Mutex<HashMap<String, Vec<u8>>>,
}

impl MemoryVault {
    /// An empty vault.
    pub fn new() -> Self {
        Self::default()
    }

    fn keys(&self) -> MutexGuard<'_, HashMap<String, Arc<NoiseSecret>>> {
        self.keys.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn blobs(&self) -> MutexGuard<'_, HashMap<String, Vec<u8>>> {
        self.blobs.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn key(&self, name: &str) -> Result<Arc<NoiseSecret>, VaultError> {
        check_name(name)?;
        self.keys().get(name).cloned().ok_or(VaultError::NotFound)
    }
}

impl KeyVault for MemoryVault {
    fn generate(&self, name: &str) -> Result<[u8; 32], VaultError> {
        check_name(name)?;
        let key = NoiseSecret::generate()?;
        let public = key.public();
        self.keys().insert(name.to_string(), Arc::new(key));
        Ok(public)
    }

    fn public(&self, name: &str) -> Result<[u8; 32], VaultError> {
        Ok(self.key(name)?.public())
    }

    fn with_secret(&self, name: &str, f: &mut dyn FnMut(&dyn NoiseKey)) -> Result<(), VaultError> {
        // The lock is released before `f` runs, so `f` may call the vault.
        let key = self.key(name)?;
        f(&*key);
        Ok(())
    }

    fn delete(&self, name: &str) -> Result<bool, VaultError> {
        check_name(name)?;
        Ok(self.keys().remove(name).is_some())
    }
}

impl BlobStore for MemoryVault {
    fn get(&self, name: &str) -> Result<Option<Vec<u8>>, VaultError> {
        check_name(name)?;
        Ok(self.blobs().get(name).cloned())
    }

    fn put(&self, name: &str, bytes: &[u8]) -> Result<(), VaultError> {
        check_name(name)?;
        self.blobs().insert(name.to_string(), bytes.to_vec());
        Ok(())
    }

    fn delete(&self, name: &str) -> Result<bool, VaultError> {
        check_name(name)?;
        Ok(self.blobs().remove(name).is_some())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A key type the vault module knows nothing of: X25519 done here with
    /// curve25519-dalek on a plain array.
    struct ForeignKey {
        private: [u8; 32],
    }

    impl NoiseKey for ForeignKey {
        fn public(&self) -> [u8; 32] {
            MontgomeryPoint::mul_base_clamped(self.private).to_bytes()
        }

        fn dh(&self, peer: &[u8; 32]) -> Option<[u8; 32]> {
            let shared = MontgomeryPoint(*peer).mul_clamped(self.private).to_bytes();
            (shared != [0u8; 32]).then_some(shared)
        }
    }

    /// A vault of foreign keys, holding one fixed key under any name.
    struct ForeignVault {
        key: ForeignKey,
    }

    impl KeyVault for ForeignVault {
        fn generate(&self, _: &str) -> Result<[u8; 32], VaultError> {
            Err(VaultError::Platform("fixed".to_string()))
        }

        fn public(&self, name: &str) -> Result<[u8; 32], VaultError> {
            check_name(name)?;
            Ok(self.key.public())
        }

        fn with_secret(
            &self,
            name: &str,
            f: &mut dyn FnMut(&dyn NoiseKey),
        ) -> Result<(), VaultError> {
            check_name(name)?;
            f(&self.key);
            Ok(())
        }

        fn delete(&self, _: &str) -> Result<bool, VaultError> {
            Ok(false)
        }
    }

    #[test]
    fn a_foreign_key_through_a_vault_agrees_with_noise_secret() {
        let vault = ForeignVault {
            key: ForeignKey { private: [7u8; 32] },
        };
        let local_public = vault.public("noise.static.ab12").unwrap();
        let remote = NoiseSecret::generate().unwrap();
        let remote_public = remote.public();

        // Each side's DH, as a handshake's `es`/`se` tokens would do it.
        let ours = with_key(&vault, "noise.static.ab12", |key| key.dh(&remote_public))
            .unwrap()
            .unwrap();
        let theirs = remote.dh(&local_public).unwrap();
        assert_eq!(ours, theirs);

        // The same key as a NoiseSecret gives the same public key and DH.
        let same = NoiseSecret::from_slice(&[7u8; 32]).unwrap();
        assert_eq!(same.public(), local_public);
        assert_eq!(same.dh(&remote_public), Some(ours));
    }

    #[test]
    fn an_all_zero_dh_is_none() {
        let key = NoiseSecret::generate().unwrap();
        assert_eq!(key.dh(&[0u8; 32]), None);
    }

    #[test]
    fn names_are_checked() {
        for good in [
            "a",
            "noise.static",
            "noise.static.0123abcd",
            "A-b_c.9",
            &"x".repeat(64),
        ] {
            assert_eq!(check_name(good), Ok(()), "{good}");
        }
        for bad in ["", ".hidden", "a/b", "a b", "ä", "key\n", &"x".repeat(65)] {
            assert_eq!(check_name(bad), Err(VaultError::InvalidName), "{bad:?}");
        }
        let vault = MemoryVault::new();
        assert_eq!(vault.generate("../x"), Err(VaultError::InvalidName));
        assert_eq!(vault.put(".x", b""), Err(VaultError::InvalidName));
    }

    #[test]
    fn a_memory_vault_generates_lends_and_deletes() {
        let vault = MemoryVault::new();
        assert_eq!(vault.public("noise.static"), Err(VaultError::NotFound));
        assert_eq!(
            with_key(&vault, "noise.static", |_| ()),
            Err(VaultError::NotFound)
        );

        let public = vault.generate("noise.static").unwrap();
        assert_eq!(vault.public("noise.static"), Ok(public));
        assert_eq!(
            with_key(&vault, "noise.static", |key| key.public()),
            Ok(public)
        );

        // Generating again replaces the key.
        let replaced = vault.generate("noise.static").unwrap();
        assert_ne!(replaced, public);
        assert_eq!(vault.public("noise.static"), Ok(replaced));

        // The lender may call the vault from inside the closure.
        let inner = with_key(&vault, "noise.static", |_| vault.public("noise.static"));
        assert_eq!(inner, Ok(Ok(replaced)));

        assert_eq!(KeyVault::delete(&vault, "noise.static"), Ok(true));
        assert_eq!(KeyVault::delete(&vault, "noise.static"), Ok(false));
        assert_eq!(vault.public("noise.static"), Err(VaultError::NotFound));
    }

    #[test]
    fn a_memory_vault_keeps_blobs() {
        let vault = MemoryVault::new();
        assert_eq!(vault.get("remotes"), Ok(None));
        vault.put("remotes", b"version = 1\n").unwrap();
        assert_eq!(vault.get("remotes"), Ok(Some(b"version = 1\n".to_vec())));
        assert_eq!(BlobStore::delete(&vault, "remotes"), Ok(true));
        assert_eq!(BlobStore::delete(&vault, "remotes"), Ok(false));
        assert_eq!(vault.get("remotes"), Ok(None));
    }

    #[test]
    fn a_secret_round_trips_its_bytes_and_hides_them_in_debug() {
        let key = NoiseSecret::generate().unwrap();
        let again = NoiseSecret::from_slice(key.expose_bytes()).unwrap();
        assert_eq!(again.public(), key.public());
        assert_eq!(format!("{key:?}"), "NoiseSecret(\"<redacted>\")");
        assert!(matches!(
            NoiseSecret::from_slice(&[0u8; 31]),
            Err(VaultError::Corrupt(_))
        ));
    }

    #[test]
    fn vault_errors_display() {
        assert!(VaultError::InvalidName.to_string().contains("1 to 64"));
        assert_eq!(
            VaultError::UnsupportedFlags(5).to_string(),
            "vault: unsupported flags 0b00000101"
        );
    }
}
