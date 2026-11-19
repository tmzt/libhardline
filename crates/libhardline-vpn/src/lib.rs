//! libhardline's VPN providers as command-emitting state machines: the VPN
//! a backend's link is reached through
//! (flankr's docs/design/20261102_03_LINK_VPN_PLAN.md, decisions 1, 2 and
//! 9; libhardline's extraction plan, decisions 7 and 8).
//!
//! The crate does no I/O and spawns no process. A [`Vpn`] is built with
//! [`Vpn::builder`]; each of its operations is a [`Task`] that asks its
//! driver, through [`VpnAction`], to run a command, ensure or read a user
//! service, or read a file, and takes the answers back (see [`task`]).
//!
//! Providers, each behind a feature (none is on by default):
//!
//! * `vpn-tailscale`: `tailscale::Tailscale`, through the `tailscale` CLI;
//! * `vpn-bitmot`: `bitmot::Bitmot`, Bitmot's raw TCP edge relay kept as
//!   a persistent user service;
//! * always: [`fake::FakeVpn`], for tests; it runs nothing and asks for
//!   nothing.
//!
//! Naming has no defaults: a provider's own id is fixed as
//! `dev.tmzt.hardline.vpn.<provider>` ([`Vpn::id`]); a tunnel's job id is
//! `<service prefix>.<provider>` ([`Vpn::job_id`]), and the builder refuses
//! to build without a service prefix.

#[cfg(feature = "vpn-bitmot")]
pub mod bitmot;
pub mod fake;
#[cfg(feature = "vpn-tailscale")]
pub mod tailscale;
pub mod task;

mod vpn;

pub use task::{CommandFailure, CommandSpec, ServiceSpec, ServiceState, Task, VpnAction};
pub use vpn::{
    BuildError, PROVIDER_ID_PREFIX, Vpn, VpnAddress, VpnBuilder, VpnChoice, VpnError,
    valid_service_prefix,
};
