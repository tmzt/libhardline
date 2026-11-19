//! TCP for a [`Client`]: dialing a remote's addresses in order, and the
//! link, the pairing request, the address check and the revoke over it.
//!
//! A core [`Connection`](libhardline_core::Connection) or
//! [`PairRequest`](libhardline_core::PairRequest) with an address plan asks
//! for each address with `Output::Dial`; this opens it with
//! [`tcp_connect`] and reports how it went. Each address gets
//! [`Client::connect_timeout`] to connect and finish its handshake (for a
//! pairing request, to read the server's ack); one that runs out is
//! reported as timed out and the next is tried.
//!
//! Liveness is the operating system's: link sockets have `SO_KEEPALIVE`.

use std::collections::VecDeque;
use std::fmt;
use std::time::Duration;

use libhardline_core::proto::{KEY_LEN, PairingPayload};
use libhardline_core::{Client, CloseReason, Event, LinkError, Output};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};
use tokio::net::{TcpSocket, TcpStream};
use tokio::time::{Instant, timeout, timeout_at};

use crate::link::{Machine, PairAnswer, answer, write};
use crate::stream::{LinkStream, READ_BUF};

/// Connects to `host:port`, trying each address it resolves to in turn,
/// each within `connect_timeout`, with `SO_KEEPALIVE` and `TCP_NODELAY`
/// set.
pub async fn tcp_connect(addr: &str, connect_timeout: Duration) -> std::io::Result<TcpStream> {
    let mut last = std::io::Error::new(
        std::io::ErrorKind::NotFound,
        format!("{addr} resolves to no address"),
    );
    for target in tokio::net::lookup_host(addr).await? {
        let socket = if target.is_ipv4() {
            TcpSocket::new_v4()?
        } else {
            TcpSocket::new_v6()?
        };
        socket.set_keepalive(true)?;
        match timeout(connect_timeout, socket.connect(target)).await {
            Ok(Ok(stream)) => {
                let _ = stream.set_nodelay(true);
                return Ok(stream);
            }
            Ok(Err(e)) => last = e,
            Err(_) => {
                last = std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    format!("connecting to {target} timed out"),
                )
            }
        }
    }
    Err(last)
}

/// Why [`connect`] or [`request_pairing`] got no link: the reason the
/// machine closed ([`CloseReason::Unreachable`] when every address
/// failed, with the last one's reason), and whether any address took a
/// TCP connection, which tells "nothing there" from "something there that
/// did not answer".
#[derive(Debug)]
pub struct DialError {
    /// Why it closed.
    pub reason: CloseReason,
    /// Whether any address took a TCP connection.
    pub opened: bool,
}

impl fmt::Display for DialError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.reason.fmt(f)
    }
}

impl std::error::Error for DialError {}

impl DialError {
    fn local(e: LinkError) -> Self {
        DialError {
            reason: CloseReason::Error(e),
            opened: false,
        }
    }
}

/// What a dial plan ended with: the transport that answered, its address,
/// and the events up to the one that stopped it and queued with it.
struct Dialed {
    io: TcpStream,
    address: String,
    events: VecDeque<Event>,
}

/// Follows `m`'s dial plan until `stop` takes one of its events.
async fn dial<M: Machine>(
    m: &mut M,
    per_address: Duration,
    mut stop: impl FnMut(&Event) -> bool,
) -> Result<Dialed, DialError> {
    let mut current: Option<(String, TcpStream)> = None;
    let mut deadline = Instant::now() + per_address;
    let mut opened = false;
    let mut stopped = false;
    let mut events = VecDeque::new();
    let mut buf = vec![0u8; READ_BUF];
    loop {
        while let Some(out) = m.output() {
            match out {
                Output::Dial(address) => {
                    current = None;
                    deadline = Instant::now() + per_address;
                    match timeout_at(deadline, tcp_connect(&address, per_address)).await {
                        Ok(Ok(io)) => {
                            opened = true;
                            current = Some((address.clone(), io));
                            m.dialed(&address, Ok(()));
                        }
                        Ok(Err(e)) => {
                            log::debug!("connecting to {address}: {e}");
                            m.dialed(&address, Err(e.kind()));
                        }
                        Err(_) => {
                            log::debug!("connecting to {address}: timed out");
                            m.dialed(&address, Err(std::io::ErrorKind::TimedOut));
                        }
                    }
                }
                Output::Transmit(bytes) => {
                    if let Some((address, io)) = &mut current
                        && let Err(e) = write(io, &bytes).await
                    {
                        m.dialed(address, Err(e.kind()));
                    }
                }
                Output::Event(Event::Closed(reason)) if !stopped => {
                    return Err(DialError { reason, opened });
                }
                Output::Event(e) => {
                    stopped |= stop(&e);
                    events.push_back(e);
                }
                _ => {}
            }
        }
        if stopped && let Some((address, io)) = current.take() {
            return Ok(Dialed {
                io,
                address,
                events,
            });
        }
        let Some((address, io)) = current.as_mut() else {
            // Nothing open and nothing asked, which a core machine never
            // leaves.
            return Err(DialError {
                reason: CloseReason::Unreachable { last: None },
                opened,
            });
        };
        match timeout_at(deadline, io.read(&mut buf)).await {
            Ok(Ok(0)) => m.eof(),
            Ok(Ok(n)) => m.input(&buf[..n]),
            Ok(Err(e)) => {
                log::debug!("reading from {address}: {e}");
                m.dialed(address, Err(e.kind()));
            }
            Err(_) => {
                log::debug!("{address}: the handshake timed out");
                m.dialed(address, Err(std::io::ErrorKind::TimedOut));
            }
        }
    }
}

/// Opens a link to the paired server whose key is `server_key`, as
/// [`Client::connect`]: TCP to `addresses` (`host:port`) in order, `IK`
/// with the device's key named `key_name` in the client's vault, carrying
/// `first` in the handshake. Each address gets
/// [`Client::connect_timeout`]. The address that answered is the stream's
/// `get_ref().peer_addr()`.
pub async fn connect(
    client: &Client,
    server_key: &[u8; KEY_LEN],
    addresses: &[String],
    key_name: &str,
    first: Option<&[u8]>,
) -> Result<LinkStream<TcpStream>, DialError> {
    let mut conn = client
        .connect(server_key, addresses, key_name, first)
        .map_err(DialError::local)?;
    let dialed = dial(&mut conn, client.connect_timeout(), |e| {
        matches!(e, Event::Ready { .. })
    })
    .await?;
    log::debug!("connected at {}", dialed.address);
    Ok(LinkStream::new(dialed.io, conn, *server_key, dialed.events))
}

/// Sends a pairing request to the server of a pairing link's `payload`, as
/// [`Client::pair`]: TCP to its addresses in order, `NK`, carrying the
/// device's new key `device_key` (`D`, which the caller made in the
/// client's vault) and the client's device name, until a server with the
/// link's key acks it. Each address gets [`Client::connect_timeout`]. A
/// link with no offer, or a client with no device name, is
/// [`LinkError::CannotPair`] (as [`DialError::reason`]).
pub async fn request_pairing(
    client: &Client,
    payload: &PairingPayload,
    device_key: &[u8; KEY_LEN],
) -> Result<PairAnswer<TcpStream>, DialError> {
    let mut request = client.pair(payload, device_key).map_err(DialError::local)?;
    let dialed = dial(&mut request, client.connect_timeout(), |e| {
        matches!(e, Event::PairAck(_))
    })
    .await?;
    Ok(answer(dialed.io, request, dialed.events, Some(dialed.address)).await)
}

/// Reads messages from `stream` for up to `wait` until `answer` makes
/// something of one: what it made, or `None` if the time ran out or the
/// link closed first.
pub async fn wait_for<T, R>(
    stream: &mut LinkStream<T>,
    wait: Duration,
    mut answer: impl FnMut(u16, &[u8]) -> Option<R>,
) -> Option<R>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    let read = async {
        loop {
            let (protocol, bytes) = stream.recv().await.ok()?;
            if let Some(r) = answer(protocol, &bytes) {
                return Some(r);
            }
        }
    };
    timeout(wait, read).await.ok().flatten()
}

/// The address check: one link to `addresses`, as [`connect`] opens it,
/// then the server's answer to `first`, read with `answered` (as
/// [`wait_for`] does) within [`Client::connect_timeout`]. Whether
/// `answered` said `true`: the server is there and still knows this
/// device. The link is closed after.
pub async fn check(
    client: &Client,
    server_key: &[u8; KEY_LEN],
    addresses: &[String],
    key_name: &str,
    first: Option<&[u8]>,
    answered: impl FnMut(u16, &[u8]) -> Option<bool>,
) -> bool {
    let Ok(mut stream) = connect(client, server_key, addresses, key_name, first).await else {
        return false;
    };
    let answer = wait_for(&mut stream, client.connect_timeout(), answered).await;
    let _ = stream.close().await;
    answer == Some(true)
}

/// The revoke: one link to `addresses`, as [`connect`] opens it, on which
/// `exchange` asks the server to forget this device (how is the app's),
/// all within `within`. Whether `exchange` said the server did; `false`
/// when the server was not reached in time. The link is closed after.
pub async fn revoke(
    client: &Client,
    server_key: &[u8; KEY_LEN],
    addresses: &[String],
    key_name: &str,
    first: Option<&[u8]>,
    within: Duration,
    exchange: impl AsyncFnOnce(&mut LinkStream<TcpStream>) -> bool,
) -> bool {
    let ask = async {
        let mut stream = connect(client, server_key, addresses, key_name, first)
            .await
            .ok()?;
        let forgot = exchange(&mut stream).await;
        let _ = stream.close().await;
        Some(forgot)
    };
    timeout(within, ask).await.ok().flatten().unwrap_or(false)
}
