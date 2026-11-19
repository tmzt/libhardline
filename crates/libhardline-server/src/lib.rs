//! libhardline's pairing server: key file, authorized keys, address choice, pairing offers.
//!
//! - [`keyfile`]: the server's static key in a 0600 file, as a
//!   [`libhardline_core::NoiseSecret`].
//! - [`auth`]: the authorized-keys file of paired clients and their roles.
//! - [`addresses`]: which addresses a pairing offer carries
//!   ([`AddressPolicy`]), and the listen-address helpers.
//! - [`machine`]: what address discovery asks of this machine
//!   ([`Machine`]), with [`FakeMachine`] for tests.
//! - [`pair_mode`]: pairing offers ([`Offer`]), the one request each
//!   holds, its answer and its expiry, with the caller's clock.
//! - [`Server`]: the profile, static key, authorized-keys file and address
//!   policy together, made by [`Server::builder`].
//!
//! Feature `vpn` lets a [`Server`] hold a `libhardline_vpn::Vpn`.
//!
//! No I/O happens here but the files: [`ServerBuilder::build`] reads or
//! creates the key file, [`Server::authorize`] reads the authorized-keys
//! file, and accepting or revoking a key writes it.

pub mod addresses;
pub mod auth;
pub mod keyfile;
pub mod machine;
pub mod pair_mode;
mod server;

pub use addresses::{AddressPolicy, OnlyThisMachine, VpnOffer};
pub use auth::{AddError, AuthEntry, AuthFile};
pub use machine::{FakeMachine, Machine};
pub use pair_mode::{
    Accepted, AnswerError, Held, HoldError, Offer, OfferEnd, OfferEvent, OfferOutput, timeout_secs,
};
pub use server::{Server, ServerBuilder, ServerError};

#[cfg(test)]
mod tests;
