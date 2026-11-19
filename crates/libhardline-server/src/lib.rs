//! libhardline's pairing server: key file, authorized keys, address choice, pairing offers.
//!
//! - [`keyfile`]: the server's static key in a 0600 file, as a
//!   [`libhardline_core::NoiseSecret`].
//! - [`auth`]: the authorized-keys file of paired clients and their roles.
//! - [`addresses`]: which addresses a pairing offer carries
//!   ([`AddressPolicy`]), and the listen-address helpers.
//! - [`machine`]: what address discovery asks of this machine
//!   ([`Machine`]), with [`FakeMachine`] for tests.

pub mod addresses;
pub mod auth;
pub mod keyfile;
pub mod machine;

pub use addresses::{AddressPolicy, OnlyThisMachine, VpnOffer};
pub use auth::{AddError, AuthEntry, AuthFile};
pub use machine::{FakeMachine, Machine};

/// The length of an X25519 key, in bytes.
// TODO: from libhardline-proto
pub(crate) const KEY_LEN: usize = 32;
