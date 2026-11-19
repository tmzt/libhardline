//! The link and the pairing request over a transport already open, client
//! or server side, each driving a libhardline-core state machine over any
//! tokio byte stream. Nothing here times out; wrap the calls in
//! `tokio::time::timeout` as you see fit.

use std::collections::VecDeque;
use std::io;

use libhardline_core::proto::{
    self, KEY_LEN, MODE_PAIR, MODE_RECONNECT, OFFER_LEN, PairAck, PairMessageError, PairRefusal,
    PairResult, Profile, WORD_COUNT,
};
use libhardline_core::{
    CloseReason, Connection, Event, LinkError, Output, PairEvent, PairOutput, PairRequest,
    PairSession, StaticKey,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::stream::{LinkStream, READ_BUF, close_error};

/// The client-side machines, driven alike: a [`Connection`] and a
/// [`PairRequest`].
pub(crate) trait Machine {
    fn input(&mut self, bytes: &[u8]);
    fn eof(&mut self);
    fn dialed(&mut self, address: &str, result: Result<(), io::ErrorKind>);
    fn output(&mut self) -> Option<Output>;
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
}

pub(crate) async fn write<W: AsyncWrite + Unpin>(io: &mut W, bytes: &[u8]) -> io::Result<()> {
    io.write_all(bytes).await?;
    io.flush().await
}

/// Drives `m` over `io` until `stop` takes one of its events (it may act
/// on the machine, as a server answering `Authorize` does). Returns every
/// event up to then, and those queued with it; the machine closing before
/// then is the error.
async fn run<T, M>(
    io: &mut T,
    m: &mut M,
    mut stop: impl FnMut(&mut M, &Event) -> bool,
) -> Result<VecDeque<Event>, LinkError>
where
    T: AsyncRead + AsyncWrite + Unpin,
    M: Machine,
{
    let mut events = VecDeque::new();
    let mut buf = vec![0u8; READ_BUF];
    let mut stopped = false;
    loop {
        let mut bytes = Vec::new();
        while let Some(out) = m.output() {
            match out {
                Output::Transmit(b) => bytes.extend_from_slice(&b),
                Output::Event(Event::Closed(reason)) if !stopped => {
                    return Err(close_error(reason));
                }
                Output::Event(e) => {
                    stopped |= stop(m, &e);
                    events.push_back(e);
                }
                _ => {}
            }
        }
        if !bytes.is_empty() {
            write(io, &bytes).await?;
        }
        if stopped {
            return Ok(events);
        }
        match io.read(&mut buf).await? {
            0 => m.eof(),
            n => m.input(&buf[..n]),
        }
    }
}

impl Machine for ServerConnection<'_> {
    fn input(&mut self, bytes: &[u8]) {
        self.0.input(bytes)
    }
    fn eof(&mut self) {
        self.0.eof()
    }
    fn dialed(&mut self, _: &str, _: Result<(), io::ErrorKind>) {}
    fn output(&mut self) -> Option<Output> {
        self.0.output()
    }
}

/// A server [`Connection`], so `run`'s `stop` can answer `Authorize`.
struct ServerConnection<'a>(&'a mut Connection);

/// The peer's key from `Ready`, and its first message, empty if none.
fn ready(events: &mut VecDeque<Event>) -> ([u8; KEY_LEN], Vec<u8>) {
    events
        .iter_mut()
        .find_map(|e| match e {
            Event::Ready { peer, first } => Some((*peer, std::mem::take(first))),
            _ => None,
        })
        .unwrap_or_default()
}

/// A connection the server accepted.
pub struct Accepted<T> {
    /// The link.
    pub stream: LinkStream<T>,
    /// The client's static X25519 public key, which `authorize` allowed.
    pub peer: [u8; KEY_LEN],
    /// The message the client carried in its first handshake message, if
    /// any.
    pub first_message: Option<Vec<u8>>,
}

/// Connects over `io`, a transport already open, to the server whose
/// static key is `server_key`, over `IK` with the local static key
/// `local`, carrying `first` (encrypted) in the first handshake message.
///
/// A server that does not authorize the key, or that has another key and
/// so cannot read the handshake, sends nothing and closes the transport,
/// which is [`LinkError::Closed`]; a reply that does not decrypt is
/// [`LinkError::Noise`]. Pass an `Arc` of the key to share it.
pub async fn reconnect<T, K>(
    mut io: T,
    profile: &Profile,
    local: K,
    server_key: &[u8; KEY_LEN],
    first: Option<&[u8]>,
) -> Result<LinkStream<T>, LinkError>
where
    T: AsyncRead + AsyncWrite + Unpin,
    K: StaticKey,
{
    let mut conn = Connection::client(profile, local, server_key, first)?;
    let events = run(&mut io, &mut conn, |_, e| matches!(e, Event::Ready { .. })).await?;
    Ok(LinkStream::new(io, conn, *server_key, events))
}

/// Accepts one link over `io` with the server's static key `local`.
///
/// Reads the mode byte, which must be [`MODE_RECONNECT`]; any other byte
/// ([`MODE_PAIR`] included) is [`LinkError::UnknownMode`]. Then reads the
/// client's first handshake message and asks `authorize` about the
/// client's static key; an unauthorized key is
/// [`LinkError::Unauthorized`] and gets no reply. On error `io` is
/// dropped, which closes the connection. Pass an `Arc` of the key to
/// share it between connections.
pub async fn accept<T, K, A>(
    mut io: T,
    profile: &Profile,
    local: K,
    authorize: A,
) -> Result<Accepted<T>, LinkError>
where
    T: AsyncRead + AsyncWrite + Unpin,
    K: StaticKey,
    A: FnOnce(&[u8; KEY_LEN]) -> bool,
{
    let mode = io.read_u8().await?;
    if mode != MODE_RECONNECT {
        return Err(LinkError::UnknownMode(mode));
    }
    accept_link(io, Connection::server(profile, local)?, authorize).await
}

async fn accept_link<T, A>(
    mut io: T,
    mut conn: Connection,
    authorize: A,
) -> Result<Accepted<T>, LinkError>
where
    T: AsyncRead + AsyncWrite + Unpin,
    A: FnOnce(&[u8; KEY_LEN]) -> bool,
{
    let mut authorize = Some(authorize);
    let mut events = run(&mut io, &mut ServerConnection(&mut conn), |c, e| match e {
        Event::Authorize { peer } => {
            let allowed = authorize.take().is_some_and(|a| a(peer));
            let _ = c.0.authorize(allowed);
            false
        }
        Event::Ready { .. } => true,
        _ => false,
    })
    .await?;
    let (peer, first) = ready(&mut events);
    Ok(Accepted {
        stream: LinkStream::new(io, conn, peer, events),
        peer,
        first_message: (!first.is_empty()).then_some(first),
    })
}

/// How the server answered a pairing request.
pub enum PairAnswer<T> {
    /// The request is held: show its [`words`](PairPending::words) and
    /// [`wait`](PairPending::wait) for the owner's answer.
    Accepted(PairPending<T>),
    /// The server refused it at once and closed the connection.
    Refused(PairRefusal),
}

/// The answer in `events`, which hold the request's ack.
pub(crate) async fn answer<T: AsyncRead + AsyncWrite + Unpin>(
    mut io: T,
    request: PairRequest,
    mut events: VecDeque<Event>,
    address: Option<String>,
) -> PairAnswer<T> {
    let ack = events.iter().find_map(|e| match e {
        Event::PairAck(ack) => Some(*ack),
        _ => None,
    });
    match ack {
        Some(PairAck::Accepted { expires_in_secs }) => {
            events.retain(|e| !matches!(e, Event::PairAck(_)));
            PairAnswer::Accepted(PairPending {
                io,
                request: Box::new(request),
                expires_in_secs,
                events,
                address,
            })
        }
        Some(PairAck::Refused(reason)) => {
            let _ = io.shutdown().await;
            PairAnswer::Refused(reason)
        }
        // `run` and `dial` return only once the ack is in.
        None => unreachable!("no ack"),
    }
}

/// An accepted pairing request, waiting for the owner's answer on the
/// server. Dropping it, or [`cancel`](Self::cancel), cancels the request.
pub struct PairPending<T> {
    io: T,
    request: Box<PairRequest>,
    expires_in_secs: u16,
    events: VecDeque<Event>,
    address: Option<String>,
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

    /// The server's static key, which `NK` authenticated.
    pub fn server_key(&self) -> [u8; KEY_LEN] {
        self.request.server_key()
    }

    /// The address that answered, when [`request_pairing`](crate::request_pairing)
    /// dialed it.
    pub fn address(&self) -> Option<&str> {
        self.address.as_deref()
    }

    /// Waits for the owner's answer, then shuts the transport down.
    /// Cancel-safe: a future dropped mid-way leaves the request waiting.
    /// Nothing here times out; bound it by
    /// [`expires_in_secs`](Self::expires_in_secs) and some grace. The
    /// server ending the session without a result is
    /// [`LinkError::Closed`].
    pub async fn wait(&mut self) -> Result<PairResult, LinkError> {
        loop {
            while let Some(e) = self.events.pop_front() {
                match e {
                    Event::Paired { result } => {
                        let _ = self.io.shutdown().await;
                        return Ok(result);
                    }
                    Event::Closed(reason) => {
                        let _ = self.io.shutdown().await;
                        return Err(close_error(reason));
                    }
                    _ => {}
                }
            }
            if self.request.is_closed() {
                return Err(LinkError::Closed);
            }
            let events = run(&mut self.io, &mut *self.request, |_, e| {
                matches!(e, Event::Paired { .. })
            })
            .await;
            match events {
                Ok(events) => self.events = events,
                Err(e) => {
                    self.request.close(CloseReason::Local);
                    let _ = self.io.shutdown().await;
                    return Err(e);
                }
            }
        }
    }

    /// Cancels the request: closes the connection, which the server reads
    /// as the device's cancel.
    pub async fn cancel(mut self) {
        self.request.close(CloseReason::Local);
        let _ = self.io.shutdown().await;
    }
}

/// Sends the pairing `request` over `io`, a transport already open, to the
/// server whose static key is `server_key` (from the link), over `NK`, and
/// reads its ack.
///
/// A server with another key cannot read the request, and a server with
/// no pairing offer open drops it: both close the connection with no reply
/// ([`LinkError::Closed`]); a reply that does not decrypt is
/// [`LinkError::Noise`]. A bad
/// device name is [`LinkError::Pairing`].
pub async fn request_pairing_over<T>(
    mut io: T,
    profile: &Profile,
    server_key: &[u8; KEY_LEN],
    request: &proto::PairRequest,
) -> Result<PairAnswer<T>, LinkError>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    let mut m = PairRequest::new(
        profile,
        server_key,
        &request.offer,
        &request.device_key,
        &request.name,
    )?;
    let events = run(&mut io, &mut m, |_, e| matches!(e, Event::PairAck(_))).await?;
    Ok(answer(io, m, events, None).await)
}

/// A pairing request, as the device sent it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairRequested {
    /// The six pairing words of the server's key, the offer and `key`, as
    /// the device shows them.
    pub words: [&'static str; WORD_COUNT],
    /// The device's name.
    pub device: String,
    /// The device's new static key, `D`.
    pub key: [u8; KEY_LEN],
    /// The offer the device's link carried: check it is the one open.
    pub offer: [u8; OFFER_LEN],
}

/// Writes what `session` queued. `Some` is the reason it ended.
async fn flush_session<T: AsyncWrite + Unpin>(
    io: &mut T,
    session: &mut PairSession,
) -> Option<CloseReason> {
    while let Some(out) = session.poll_output() {
        match out {
            PairOutput::Transmit(bytes) => {
                if let Err(e) = write(io, &bytes).await {
                    session.close(CloseReason::Error(e.into()));
                }
            }
            PairOutput::Event(PairEvent::Ended(reason)) => {
                let _ = io.shutdown().await;
                return Some(reason);
            }
            _ => {}
        }
    }
    None
}

/// A pairing request the server has read but not answered. Answer it with
/// [`respond`](Self::respond), or drop it to close the connection with no
/// reply, as a server with no offer open does.
pub struct PairIncoming<T> {
    io: T,
    session: PairSession,
    /// The request, or why it could not be read: answer that with
    /// [`PairRefusal::Malformed`].
    pub request: Result<PairRequested, PairMessageError>,
}

impl<T: AsyncRead + AsyncWrite + Unpin> PairIncoming<T> {
    /// Sends `ack` in the second handshake message. After
    /// [`PairAck::Accepted`] the request is held: show the words, and
    /// answer with the returned [`PairHeld`]. After a refusal the
    /// connection is closed and this is `None`. Accepting a request that
    /// did not read is [`LinkError::Pairing`].
    pub async fn respond(mut self, ack: PairAck) -> Result<Option<PairHeld<T>>, LinkError> {
        self.session.ack(ack)?;
        match flush_session(&mut self.io, &mut self.session).await {
            Some(CloseReason::Done) => Ok(None),
            Some(reason) => Err(close_error(reason)),
            None => Ok(Some(PairHeld {
                io: self.io,
                session: self.session,
            })),
        }
    }
}

/// An accepted pairing request, held for the owner's answer.
pub struct PairHeld<T> {
    io: T,
    session: PairSession,
}

impl<T: AsyncRead + AsyncWrite + Unpin> PairHeld<T> {
    /// Tells the device how its request ended, as one message of protocol
    /// 0, and closes the connection. After the device has gone
    /// ([`closed`](Self::closed)) this is [`LinkError::Closed`].
    pub async fn send_result(mut self, result: PairResult) -> Result<(), LinkError> {
        self.session.result(result)?;
        match flush_session(&mut self.io, &mut self.session).await {
            Some(CloseReason::Done) | None => Ok(()),
            Some(reason) => Err(close_error(reason)),
        }
    }

    /// Waits until the device ends the session (its cancel), and returns
    /// why: [`CloseReason::PeerClosed`] when it closed the connection.
    /// Cancel-safe, so it can be raced against the owner's answer.
    pub async fn closed(&mut self) -> CloseReason {
        let mut buf = vec![0u8; READ_BUF];
        loop {
            if let Some(reason) = flush_session(&mut self.io, &mut self.session).await {
                return reason;
            }
            if self.session.is_closed() {
                return CloseReason::Local;
            }
            match self.io.read(&mut buf).await {
                Ok(0) => self.session.handle_eof(),
                Ok(n) => {
                    let _ = self.session.handle_input(&buf[..n]);
                }
                Err(e) => self.session.close(CloseReason::Error(e.into())),
            }
        }
    }
}

/// Accepts one pairing request over `io` with the server's static key
/// `local`: reads the mode byte, which must be [`MODE_PAIR`] (any other is
/// [`LinkError::UnknownMode`]), then the request.
pub async fn accept_pair<T, K>(
    mut io: T,
    profile: &Profile,
    local: K,
) -> Result<PairIncoming<T>, LinkError>
where
    T: AsyncRead + AsyncWrite + Unpin,
    K: StaticKey,
{
    let mode = io.read_u8().await?;
    if mode != MODE_PAIR {
        return Err(LinkError::UnknownMode(mode));
    }
    read_request(io, PairSession::new(profile, local)?).await
}

async fn read_request<T: AsyncRead + AsyncWrite + Unpin>(
    mut io: T,
    mut session: PairSession,
) -> Result<PairIncoming<T>, LinkError> {
    let mut buf = vec![0u8; READ_BUF];
    loop {
        while let Some(out) = session.poll_output() {
            let request = match out {
                PairOutput::Event(PairEvent::Request {
                    words,
                    device,
                    key,
                    offer,
                }) => Ok(PairRequested {
                    words,
                    device,
                    key,
                    offer,
                }),
                PairOutput::Event(PairEvent::Malformed(e)) => Err(e),
                PairOutput::Event(PairEvent::Ended(reason)) => return Err(close_error(reason)),
                _ => continue,
            };
            return Ok(PairIncoming {
                io,
                session,
                request,
            });
        }
        match io.read(&mut buf).await {
            Ok(0) => session.handle_eof(),
            Ok(n) => {
                let _ = session.handle_input(&buf[..n]);
            }
            Err(e) => session.close(CloseReason::Error(e.into())),
        }
    }
}

/// A connection the server accepted on a listener that takes both kinds.
pub enum Incoming<T> {
    /// An `IK` connection from an authorized device, as [`accept`] returns.
    Link(Accepted<T>),
    /// A pairing request, as [`accept_pair`] returns.
    Pair(Box<PairIncoming<T>>),
}

/// Accepts one connection of either kind, by its mode byte:
/// [`MODE_RECONNECT`] as [`accept`] (with `authorize`), [`MODE_PAIR`] as
/// [`accept_pair`]. Any other byte is [`LinkError::UnknownMode`]. A server
/// with no pairing offer open drops an [`Incoming::Pair`] unanswered.
pub async fn accept_incoming<T, K, A>(
    mut io: T,
    profile: &Profile,
    local: K,
    authorize: A,
) -> Result<Incoming<T>, LinkError>
where
    T: AsyncRead + AsyncWrite + Unpin,
    K: StaticKey,
    A: FnOnce(&[u8; KEY_LEN]) -> bool,
{
    match io.read_u8().await? {
        MODE_RECONNECT => Ok(Incoming::Link(
            accept_link(io, Connection::server(profile, local)?, authorize).await?,
        )),
        MODE_PAIR => Ok(Incoming::Pair(Box::new(
            read_request(io, PairSession::new(profile, local)?).await?,
        ))),
        mode => Err(LinkError::UnknownMode(mode)),
    }
}
