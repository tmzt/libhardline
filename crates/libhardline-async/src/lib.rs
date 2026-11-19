//! libhardline's futures-io adapter: the link and the pairing request of
//! `libhardline-core` driven over any byte stream with
//! [`futures_io::AsyncRead`] and [`futures_io::AsyncWrite`].
//!
//! It brings no runtime, timers or sockets: it runs on the caller's
//! executor (smol, async-std, or tokio through the `async-compat` crate's
//! `Compat`), and the caller opens the transports. The device side has
//! [`reconnect`] over a transport already open, and [`connect`] and
//! [`request_pairing`], which dial a server's addresses through a
//! connector the caller gives, `FnMut(String) -> impl Future<Output =
//! io::Result<T>>`. The server side has [`accept`], [`accept_pair`] and
//! [`accept_incoming`] over a transport the caller accepted. An open link
//! is a [`LinkStream`].
//!
//! Nothing here times out: wrap the dial, the handshake and a pairing
//! request's wait with your executor's timer.

mod client;
mod io;
mod server;
mod stream;

pub use client::{PairAnswer, PairPending, connect, reconnect, request_pairing};
pub use server::{
    Accepted, Incoming, PairHeld, PairIncoming, PairRequested, accept, accept_incoming, accept_pair,
};
pub use stream::LinkStream;
