//! The device side: [`reconnect`] over a transport already open,
//! [`connect`] and [`request_pairing`] over the addresses they are given,
//! dialed by the caller's connector.

use std::future::Future;
use std::io;

use futures_io::{AsyncRead, AsyncWrite};
use libhardline_core::proto::{
    KEY_LEN, PairAck, PairRefusal, PairResult, PairingPayload, Profile, WORD_COUNT,
};
use libhardline_core::{
    Client, CloseReason, Connection, Event, LinkError, Output, PairRequest, StaticKey,
};

use crate::io::{READ_BUF, close, link_error, read, write_all};
use crate::stream::LinkStream;

/// What the driver needs of [`Connection`] and [`PairRequest`], which are
/// driven alike.
trait Machine {
    fn input(&mut self, bytes: &[u8]);
    fn eof(&mut self);
    fn dialed(&mut self, address: &str, result: Result<(), io::ErrorKind>);
    fn output(&mut self) -> Option<Output>;
    fn fail(&mut self, error: io::Error);
}

impl Machine for Connection {
    fn input(&mut self, bytes: &[u8]) {
        let _ = self.handle_input(bytes);
    }
    fn eof(&mut self) {
        self.handle_eof();
    }
    fn dialed(&mut self, address: &str, result: Result<(), io::ErrorKind>) {
        self.handle_dialed(address, result);
    }
    fn output(&mut self) -> Option<Output> {
        self.poll_output()
    }
    fn fail(&mut self, error: io::Error) {
        self.close(CloseReason::Error(error.into()));
    }
}

impl Machine for PairRequest {
    fn input(&mut self, bytes: &[u8]) {
        let _ = self.handle_input(bytes);
    }
    fn eof(&mut self) {
        self.handle_eof();
    }
    fn dialed(&mut self, address: &str, result: Result<(), io::ErrorKind>) {
        self.handle_dialed(address, result);
    }
    fn output(&mut self) -> Option<Output> {
        self.poll_output()
    }
    fn fail(&mut self, error: io::Error) {
        self.close(CloseReason::Error(error.into()));
    }
}

/// The transport a client machine is on, and the address it was dialed
/// at (none for a transport the caller opened).
struct Wire<T> {
    io: Option<T>,
    address: Option<String>,
}

impl<T: AsyncRead + AsyncWrite + Unpin> Wire<T> {
    /// A transport failure: with an address plan the machine moves to the
    /// next address, otherwise it closes.
    fn failed(&self, m: &mut impl Machine, error: io::Error) {
        match &self.address {
            Some(address) => m.dialed(address, Err(error.kind())),
            None => m.fail(error),
        }
    }

    async fn shut(&mut self) {
        if let Some(mut io) = self.io.take() {
            let _ = close(&mut io).await;
        }
    }
}

/// Drives `m` until it reports an event `done` takes, which is returned
/// with the transport it came on. `Closed` before that is the error.
async fn drive<T, M, F, Fut>(
    m: &mut M,
    wire: &mut Wire<T>,
    dial: &mut F,
    done: fn(&Event) -> bool,
) -> Result<Event, LinkError>
where
    T: AsyncRead + AsyncWrite + Unpin,
    M: Machine,
    F: FnMut(String) -> Fut,
    Fut: Future<Output = io::Result<T>>,
{
    let mut buf = vec![0u8; READ_BUF];
    loop {
        while let Some(out) = m.output() {
            match out {
                Output::Transmit(bytes) => {
                    let written = match wire.io.as_mut() {
                        Some(io) => write_all(io, &bytes).await,
                        None => Ok(()),
                    };
                    if let Err(e) = written {
                        wire.failed(m, e);
                    }
                }
                Output::Dial(address) => {
                    wire.shut().await;
                    wire.address = Some(address.clone());
                    match dial(address.clone()).await {
                        Ok(io) => {
                            wire.io = Some(io);
                            m.dialed(&address, Ok(()));
                        }
                        Err(e) => m.dialed(&address, Err(e.kind())),
                    }
                }
                Output::Event(event) if done(&event) => return Ok(event),
                Output::Event(Event::Closed(reason)) => {
                    wire.shut().await;
                    return Err(link_error(reason));
                }
                _ => {}
            }
        }
        let Some(io) = wire.io.as_mut() else {
            return Err(LinkError::Closed);
        };
        match read(io, &mut buf).await {
            Ok(0) => m.eof(),
            Ok(n) => m.input(&buf[..n]),
            Err(e) => wire.failed(m, e),
        }
    }
}

/// A connector that is never called: the machine was given an open
/// transport and has no addresses.
fn no_dial<T>(_: String) -> std::future::Ready<io::Result<T>> {
    std::future::ready(Err(io::ErrorKind::Unsupported.into()))
}

fn is_ready(event: &Event) -> bool {
    matches!(event, Event::Ready { .. })
}

fn is_ack(event: &Event) -> bool {
    matches!(event, Event::PairAck(_))
}

/// Connects over `io`, a transport already open, to the server whose
/// static key is `server_key`, over `IK` with the local static key
/// `local`, carrying `first` (encrypted) in the first handshake message.
///
/// A server that does not authorize the key, or that has another key and
/// so cannot read the handshake, sends nothing and closes the transport,
/// which is [`LinkError::Closed`]; a reply that does not decrypt is
/// [`LinkError::Noise`].
pub async fn reconnect<T, K>(
    io: T,
    profile: &Profile,
    local: K,
    server_key: &[u8; KEY_LEN],
    first: Option<&[u8]>,
) -> Result<LinkStream<T>, LinkError>
where
    T: AsyncRead + AsyncWrite + Unpin,
    K: StaticKey + 'static,
{
    let mut conn = Connection::client(profile, local, server_key, first)?;
    let mut wire = Wire {
        io: Some(io),
        address: None,
    };
    drive(&mut conn, &mut wire, &mut no_dial, is_ready).await?;
    let io = wire.io.ok_or(LinkError::Closed)?;
    Ok(LinkStream::new(io, conn, *server_key))
}

/// Connects to a paired server, as
/// [`Client::connect`](libhardline_core::Client::connect): its static key
/// `server_key`, its `addresses` (`host:port`) tried in order, the
/// device's key `key_name` in the client's vault, and `first` carried in
/// the handshake.
///
/// `dial` opens a transport to one address, for example
/// `|address| async move { TcpStream::connect(address).await }` with
/// smol's or async-std's `TcpStream`. An address whose dial or handshake
/// fails moves to the next; when none is left, the last one's error is
/// returned. futures-io has no timers, so nothing here times out: bound
/// each dial inside `dial`, and the whole call, with your executor's timer
/// ([`Client::connect_timeout`](libhardline_core::Client::connect_timeout)
/// is the time the client was configured with).
pub async fn connect<T, F, Fut>(
    client: &Client,
    server_key: &[u8; KEY_LEN],
    addresses: &[String],
    key_name: &str,
    first: Option<&[u8]>,
    mut dial: F,
) -> Result<LinkStream<T>, LinkError>
where
    T: AsyncRead + AsyncWrite + Unpin,
    F: FnMut(String) -> Fut,
    Fut: Future<Output = io::Result<T>>,
{
    let mut conn = client.connect(server_key, addresses, key_name, first)?;
    let mut wire = Wire {
        io: None,
        address: None,
    };
    drive(&mut conn, &mut wire, &mut dial, is_ready).await?;
    let io = wire.io.ok_or(LinkError::Closed)?;
    Ok(LinkStream::new(io, conn, *server_key))
}

/// How the server answered a pairing request.
pub enum PairAnswer<T> {
    /// The request is held: show its [`words`](PairPending::words) and
    /// [`wait`](PairPending::wait) for the owner's answer.
    Accepted(PairPending<T>),
    /// The server refused it at once and closed the connection.
    Refused(PairRefusal),
}

/// Sends a pairing request to the server of a pairing link's `payload`,
/// as [`Client::pair`](libhardline_core::Client::pair): at the link's
/// addresses, dialed by `dial` as [`connect`] dials, for the device's new
/// key `device_key` (`D`, made by the caller in the client's vault), and
/// reads the server's ack.
///
/// A server with another key cannot read the request, and a server with
/// no pairing offer open drops it: both close the connection with no
/// reply, as an address that failed, and the next address is tried; a
/// reply that does not decrypt is [`LinkError::Noise`]. Nothing here times
/// out; see [`connect`].
pub async fn request_pairing<T, F, Fut>(
    client: &Client,
    payload: &PairingPayload,
    device_key: &[u8; KEY_LEN],
    mut dial: F,
) -> Result<PairAnswer<T>, LinkError>
where
    T: AsyncRead + AsyncWrite + Unpin,
    F: FnMut(String) -> Fut,
    Fut: Future<Output = io::Result<T>>,
{
    let mut request = client.pair(payload, device_key)?;
    let mut wire = Wire {
        io: None,
        address: None,
    };
    let event = drive(&mut request, &mut wire, &mut dial, is_ack).await?;
    match event {
        Event::PairAck(PairAck::Accepted { expires_in_secs }) => {
            let io = wire.io.ok_or(LinkError::Closed)?;
            Ok(PairAnswer::Accepted(PairPending {
                io,
                request: Box::new(request),
                expires_in_secs,
            }))
        }
        Event::PairAck(PairAck::Refused(reason)) => {
            wire.shut().await;
            Ok(PairAnswer::Refused(reason))
        }
        _ => unreachable!("drive returns only an ack"),
    }
}

/// An accepted pairing request, waiting for the owner's answer on the
/// server. Dropping it, or [`cancel`](Self::cancel), cancels the request.
pub struct PairPending<T> {
    io: T,
    request: Box<PairRequest>,
    expires_in_secs: u16,
}

impl<T: AsyncRead + AsyncWrite + Unpin> PairPending<T> {
    /// The six words both sides show, for the owner to compare.
    pub fn words(&self) -> [&'static str; WORD_COUNT] {
        self.request.words()
    }

    /// The seconds the server said were left on its offer: the owner's
    /// answer comes within them.
    pub fn expires_in_secs(&self) -> u16 {
        self.expires_in_secs
    }

    /// The device's new key, `D`, which the server adds when the owner
    /// accepts.
    pub fn device_key(&self) -> [u8; KEY_LEN] {
        self.request.device_key()
    }

    /// Waits for the owner's answer. Cancel-safe: a future dropped mid-way
    /// leaves the request waiting. Nothing here times out; bound it by
    /// [`expires_in_secs`](Self::expires_in_secs) with your executor's
    /// timer. The server ending the session without a result is
    /// [`LinkError::Closed`].
    pub async fn wait(&mut self) -> Result<PairResult, LinkError> {
        let mut buf = vec![0u8; READ_BUF];
        loop {
            while let Some(out) = self.request.poll_output() {
                match out {
                    Output::Event(Event::Paired { result }) => {
                        let _ = close(&mut self.io).await;
                        return Ok(result);
                    }
                    Output::Event(Event::Closed(reason)) => {
                        let _ = close(&mut self.io).await;
                        return Err(link_error(reason));
                    }
                    _ => {}
                }
            }
            if self.request.is_closed() {
                return Err(LinkError::Closed);
            }
            match read(&mut self.io, &mut buf).await {
                Ok(0) => self.request.handle_eof(),
                Ok(n) => {
                    let _ = self.request.handle_input(&buf[..n]);
                }
                Err(e) => self.request.close(CloseReason::Error(e.into())),
            }
        }
    }

    /// Cancels the request: closes the connection, which the server reads
    /// as the device's cancel.
    pub async fn cancel(mut self) {
        self.request.close(CloseReason::Local);
        let _ = close(&mut self.io).await;
    }
}
