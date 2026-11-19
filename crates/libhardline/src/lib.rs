//! libhardline: a paired Noise link between an app and its backend.
//!
//! This is the facade. With no features it is [`libhardline_core`],
//! re-exported at the root: the sans-IO link and pairing state machines, the
//! key-vault traits, the remotes list and the pasted-link reader, with the
//! wire format under [`proto`]. Each feature adds one crate as a module:
//!
//! | Feature | Module | Crate |
//! | --- | --- | --- |
//! | `server` | [`server`] | `libhardline-server` |
//! | `vpn-tailscale`, `vpn-bitmot` | [`vpn`] | `libhardline-vpn` |
//! | `jsonrpc` | [`jsonrpc`] | `libhardline-jsonrpc` |
//! | `files` | [`files`] | `libhardline-files` |
//! | `tokio` | [`tokio`] | `libhardline-tokio` |
//! | `async-compat` | [`futures`] | `libhardline-async` |
//!
//! Every app names its own URL scheme with
//! `proto::Profile::builder().url_scheme(…)`; there is no default.

#![cfg_attr(docsrs, feature(doc_cfg))]

pub use libhardline_core::*;

/// The pairing server (feature `server`).
#[cfg(feature = "server")]
pub use libhardline_server as server;

/// The VPN providers (features `vpn-tailscale`, `vpn-bitmot`).
#[cfg(any(feature = "vpn-tailscale", feature = "vpn-bitmot"))]
pub use libhardline_vpn as vpn;

/// JSON-RPC 2.0 types on an app-chosen protocol number (feature `jsonrpc`).
#[cfg(feature = "jsonrpc")]
pub use libhardline_jsonrpc as jsonrpc;

/// The file-backed key vault and blob store (feature `files`).
#[cfg(feature = "files")]
pub use libhardline_files as files;

/// The tokio adapter (feature `tokio`).
#[cfg(feature = "tokio")]
pub use libhardline_tokio as tokio;

/// The futures-io adapter (feature `async-compat`).
#[cfg(feature = "async-compat")]
pub use libhardline_async as futures;
