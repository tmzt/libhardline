//! libhardline's sans-IO link and pairing state machines, key-vault traits and remotes list.

pub mod pasted;
pub mod remotes;
pub mod scan;
pub mod vault;

pub use pasted::{PastedLink, read_pairing};
pub use remotes::{
    LEGACY_KEY_NAME, MAX_REMOTES, NICKNAME_MAX, RemoteId, RemoteInfo, Remotes, RemotesStore,
    ServerRecord, base_hostname, decode_legacy_server, decode_remotes, encode_remotes,
    fingerprint_hex, migrated, nickname,
};
pub use scan::{Pairing, is_loopback};
pub use vault::{
    BlobStore, KeyVault, MemoryVault, NoiseKey, NoiseSecret, VaultError, check_name, with_key,
};
