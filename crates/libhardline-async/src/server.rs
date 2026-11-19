//! The server side: [`accept`] a link, [`accept_pair`] a pairing request,
//! or [`accept_incoming`] either by its mode byte, over a transport the
//! caller accepted.

use futures_io::{AsyncRead, AsyncWrite};
use libhardline_core::proto::{
    KEY_LEN, MODE_PAIR, MODE_RECONNECT, OFFER_LEN, PairAck, PairMessageError, PairResult, Profile,
    WORD_COUNT,
};
use libhardline_core::{
    CloseReason, Connection, Event, Incoming as Mode, LinkError, Output, PairEvent, PairOutput,
    PairSession, StaticKey,
};

use crate::io::{READ_BUF, close, link_error, read, read_byte, write_all};
use crate::stream::LinkStream;

/// A link the server accepted.
pub struct Accepted<T> {
    /// The open link.
    pub stream: LinkStream<T>,
    /// The client's static X25519 public key, which `authorize` allowed.
    pub peer: [u8; KEY_LEN],
    /// The message the client carried in its first handshake message, if
    /// any.
    pub first_message: Option<Vec<u8>>,
}

/// A connection [`accept_incoming`] took, by its mode byte.
pub enum Incoming<T> {
    /// An `IK` link from an authorized client, as [`accept`] returns.
    Link(Accepted<T>),
    /// A pairing request, as [`accept_pair`] returns. A server with no
    /// pairing offer open drops it unanswered.
    Pair(Box<PairIncoming<T>>),
}

/// Accepts one link over `io` with the server's static key `local`.
///
/// Reads the mode byte, which must be
/// [`MODE_RECONNECT`] (any other is [`LinkError::UnknownMode`]), then the
/// client's first handshake message, and asks `authorize` about the
/// client's static key. An unauthorized key is [`LinkError::Unauthorized`]
/// and gets no reply. On any error the transport is closed. Pass an
/// `Arc` of the key to share it between connections.
pub async fn accept<T, K, A>(
    mut io: T,
    profile: &Profile,
    local: K,
    authorize: A,
) -> Result<Accepted<T>, LinkError>
where
    T: AsyncRead + AsyncWrite + Unpin,
    K: StaticKey + 'static,
    A: FnOnce(&[u8; KEY_LEN]) -> bool,
{
    let mode = read_byte(&mut io).await?;
    if mode != MODE_RECONNECT {
        let _ = close(&mut io).await;
        return Err(LinkError::UnknownMode(mode));
    }
    let conn = Connection::server(profile, local)?;
    accept_link(io, conn, authorize).await
}

/// Accepts one connection of either kind, by its mode byte:
/// [`MODE_RECONNECT`] as [`accept`] (with `authorize`), [`MODE_PAIR`] as
/// [`accept_pair`]. Any other byte is [`LinkError::UnknownMode`].
pub async fn accept_incoming<T, K, A>(
    mut io: T,
    profile: &Profile,
    local: K,
    authorize: A,
) -> Result<Incoming<T>, LinkError>
where
    T: AsyncRead + AsyncWrite + Unpin,
    K: StaticKey + 'static,
    A: FnOnce(&[u8; KEY_LEN]) -> bool,
{
    let mode = read_byte(&mut io).await?;
    match Mode::accept(profile, local, mode) {
        Ok(Mode::Link(conn)) => Ok(Incoming::Link(accept_link(io, conn, authorize).await?)),
        Ok(Mode::Pair(session)) => Ok(Incoming::Pair(Box::new(read_request(io, session).await?))),
        Err(e) => {
            let _ = close(&mut io).await;
            Err(e)
        }
    }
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
    let mut buf = vec![0u8; READ_BUF];
    loop {
        while let Some(out) = conn.poll_output() {
            match out {
                Output::Transmit(bytes) => {
                    if let Err(e) = write_all(&mut io, &bytes).await {
                        conn.close(CloseReason::Error(e.into()));
                    }
                }
                Output::Event(Event::Authorize { peer }) => {
                    let allowed = authorize.take().is_some_and(|f| f(&peer));
                    conn.authorize(allowed)?;
                }
                Output::Event(Event::Ready { peer, first }) => {
                    return Ok(Accepted {
                        stream: LinkStream::new(io, conn, peer),
                        peer,
                        first_message: (!first.is_empty()).then_some(first),
                    });
                }
                Output::Event(Event::Closed(reason)) => {
                    let _ = close(&mut io).await;
                    return Err(link_error(reason));
                }
                _ => {}
            }
        }
        match read(&mut io, &mut buf).await {
            Ok(0) => conn.handle_eof(),
            Ok(n) => {
                let _ = conn.handle_input(&buf[..n]);
            }
            Err(e) => conn.close(CloseReason::Error(e.into())),
        }
    }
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

/// A pairing request the server has read but not answered. Answer it with
/// [`respond`](Self::respond), or drop it to close the connection with no
/// reply, as a server with no offer open does.
pub struct PairIncoming<T> {
    io: T,
    session: PairSession,
    /// The request, or why it could not be read: answer that with
    /// [`PairRefusal::Malformed`](libhardline_core::proto::PairRefusal::Malformed).
    pub request: Result<PairRequested, PairMessageError>,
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
    K: StaticKey + 'static,
{
    let mode = read_byte(&mut io).await?;
    if mode != MODE_PAIR {
        let _ = close(&mut io).await;
        return Err(LinkError::UnknownMode(mode));
    }
    let session = PairSession::new(profile, local)?;
    read_request(io, session).await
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
                PairOutput::Event(PairEvent::Ended(reason)) => {
                    let _ = close(&mut io).await;
                    return Err(link_error(reason));
                }
                _ => continue,
            };
            return Ok(PairIncoming {
                io,
                session,
                request,
            });
        }
        match read(&mut io, &mut buf).await {
            Ok(0) => session.handle_eof(),
            Ok(n) => {
                let _ = session.handle_input(&buf[..n]);
            }
            Err(e) => session.close(CloseReason::Error(e.into())),
        }
    }
}

/// Writes what `session` queued. `Some` is the reason it ended.
async fn flush_session<T: AsyncWrite + Unpin>(
    io: &mut T,
    session: &mut PairSession,
) -> Option<CloseReason> {
    while let Some(out) = session.poll_output() {
        match out {
            PairOutput::Transmit(bytes) => {
                if let Err(e) = write_all(io, &bytes).await {
                    session.close(CloseReason::Error(e.into()));
                }
            }
            PairOutput::Event(PairEvent::Ended(reason)) => {
                let _ = close(io).await;
                return Some(reason);
            }
            _ => {}
        }
    }
    None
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
            Some(reason) => Err(link_error(reason)),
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
    /// Tells the device how its request ended and closes the connection.
    /// After the device has gone ([`closed`](Self::closed)) this is
    /// [`LinkError::Closed`].
    pub async fn send_result(mut self, result: PairResult) -> Result<(), LinkError> {
        self.session.result(result)?;
        match flush_session(&mut self.io, &mut self.session).await {
            Some(CloseReason::Done) | None => Ok(()),
            Some(reason) => Err(link_error(reason)),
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
            match read(&mut self.io, &mut buf).await {
                Ok(0) => self.session.handle_eof(),
                Ok(n) => {
                    let _ = self.session.handle_input(&buf[..n]);
                }
                Err(e) => self.session.close(CloseReason::Error(e.into())),
            }
        }
    }
}
