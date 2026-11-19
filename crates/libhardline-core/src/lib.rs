//! libhardline's sans-IO link and pairing state machines, key-vault traits and remotes list.
//!
//! The link is Noise over any byte stream, with no I/O here: a
//! [`Connection`] is one link (`IK`, client or server side), a
//! [`PairRequest`] and a [`PairSession`] the two sides of one pairing
//! request (`NK`), each a state machine its owner drives with the bytes
//! it reads and the [`Output`] it polls. [`Client`] holds a device's
//! configuration and makes them. The local static key is a [`StaticKey`],
//! which does its own Diffie-Hellman, so a private key can stay in a
//! [`KeyVault`] ([`VaultStaticKey`]) and out of the Noise library.
//!
//! The handshakes do not time out by themselves: the owner bounds them
//! ([`Client::connect_timeout`]).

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

mod backoff;
mod client;
mod connection;
mod error;
mod handshake;
mod keys;
mod pair;
mod resolver;

#[cfg(test)]
mod tests;

pub use libhardline_proto as proto;

pub use vault::{
    BlobStore, KeyVault, MemoryVault, NoiseKey, NoiseSecret, VaultError, check_name, with_key,
};

pub use backoff::Backoff;
pub use client::{CONNECT_TIMEOUT_DEFAULT, Client, ClientBuilder, ClientError};
pub use connection::{Connection, Event, Output};
pub use error::{CloseReason, LinkError, NoiseError};
pub use handshake::{Incoming, Mode};
pub use keys::{StaticKey, StaticKeypair, VaultStaticKey, generate_keypair, public_key};
pub use pair::{
    PAIR_TIMEOUT_DEFAULT_SECS, PAIR_TIMEOUT_MAX_SECS, PairEvent, PairOutput, PairRequest,
    PairSession, generate_offer,
};
