//! libhardline's sans-IO link and pairing state machines, key-vault traits and remotes list.

pub mod vault;

pub use vault::{
    BlobStore, KeyVault, MemoryVault, NoiseKey, NoiseSecret, VaultError, check_name, with_key,
};
