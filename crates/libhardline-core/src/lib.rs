//! libhardline's sans-IO link and pairing state machines, key-vault traits and remotes list.

pub mod scan;
pub mod vault;

pub use scan::{Pairing, is_loopback};
pub use vault::{
    BlobStore, KeyVault, MemoryVault, NoiseKey, NoiseSecret, VaultError, check_name, with_key,
};
