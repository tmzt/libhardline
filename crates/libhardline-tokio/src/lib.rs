//! libhardline's tokio adapter: the link and the pairing request of
//! `libhardline-core` driven over tokio's I/O.
//!
//! * Over a transport already open (any `AsyncRead + AsyncWrite`), device
//!   side: [`reconnect`] and [`request_pairing_over`]; server side:
//!   [`accept`], [`accept_pair`] and [`accept_incoming`]. An open link is
//!   a [`LinkStream`]; [`LinkStream::into_split`] gives halves for two
//!   tasks.
//! * Over TCP, for a [`Client`](libhardline_core::Client): [`connect`] and
//!   [`request_pairing`] dial a server's addresses in order
//!   ([`tcp_connect`]), each within the client's connect timeout;
//!   [`check`] and [`revoke`] are one short link each.
//! * [`listen()`]: a libhardline-server `Server` on a TCP listener, giving
//!   authorized links ([`Listener::accept`]) and running pairing offers
//!   ([`Listener::pair`]).
//! * [`ThisMachine`]: libhardline-server's [`Machine`](libhardline_server::machine::Machine)
//!   for the machine this runs on.
//! * [`vpn`]: drives libhardline-vpn's tasks, running their commands with
//!   `tokio::process` and reading their files with `tokio::fs`.

mod link;
pub mod listen;
mod machine;
mod net;
mod stream;
pub mod vpn;

pub use link::{
    Accepted, Incoming, PairAnswer, PairHeld, PairIncoming, PairPending, PairRequested, accept,
    accept_incoming, accept_pair, reconnect, request_pairing_over,
};
pub use listen::{HANDSHAKE_TIMEOUT, Linked, Listener, PairingRun, listen};
pub use machine::ThisMachine;
pub use net::{DialError, check, connect, request_pairing, revoke, tcp_connect, wait_for};
pub use stream::{LinkReader, LinkStream, LinkWriter};
