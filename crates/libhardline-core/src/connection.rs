//! [`Connection`]: one link, client or server side, as a state machine
//! that does no I/O.

use std::collections::VecDeque;
use std::sync::Arc;
use std::time::Instant;

use libhardline_proto::{
    Frame, KEY_LEN, MAX_CHUNK, MAX_FIRST_MESSAGE, MAX_FRAME, MAX_MESSAGE, MAX_PROTOCOL,
    MODE_RECONNECT, PairAck, PairResult, Profile,
};
use snow::{HandshakeState, TransportState};

use crate::error::{CloseReason, LinkError};
use crate::handshake::{Frames, framed, ik_initiator, ik_responder, remote_static};
use crate::keys::StaticKey;

/// What a [`Connection`] or a [`PairRequest`](crate::PairRequest) asks of
/// its owner; see [`Connection`].
#[derive(Debug)]
#[non_exhaustive]
pub enum Output {
    /// Write these bytes to the transport.
    Transmit(Vec<u8>),
    /// Something happened.
    Event(Event),
    /// Wake at this instant and call `handle_timeout`. Not emitted by this
    /// version.
    Timeout(Instant),
    /// Client only: close any open transport, open one to this address
    /// (`host:port`), and call `handle_dialed` with how it went.
    Dial(String),
}

/// What happened on a [`Connection`] or a
/// [`PairRequest`](crate::PairRequest).
#[derive(Debug)]
#[non_exhaustive]
pub enum Event {
    /// Server: the client's handshake names this static key. Answer with
    /// [`Connection::authorize`]; until then the connection waits.
    Authorize {
        /// The client's static X25519 public key.
        peer: [u8; KEY_LEN],
    },
    /// The handshake finished.
    Ready {
        /// The peer's static key, authenticated by the handshake.
        peer: [u8; KEY_LEN],
        /// Server: the message the client carried in its first handshake
        /// message, empty if none. Client: always empty.
        first: Vec<u8>,
    },
    /// One whole message.
    Message {
        /// Its protocol number, 0 to 14.
        protocol: u16,
        /// Its bytes.
        bytes: Vec<u8>,
    },
    /// [`PairRequest`](crate::PairRequest) only: the server's answer to the
    /// request. After [`PairAck::Accepted`] both sides show the
    /// [`words`](crate::PairRequest::words) and the request waits for its
    /// result, at most the seconds the ack gives (the owner's to time);
    /// after a refusal it closes with [`CloseReason::Done`].
    PairAck(PairAck),
    /// [`PairRequest`](crate::PairRequest) only: how the accepted request
    /// ended. It then closes with [`CloseReason::Done`].
    Paired {
        /// The server's result.
        result: PairResult,
    },
    /// The link closed; nothing more will happen.
    Closed(CloseReason),
}

/// The transport keys of a finished handshake, and a message being
/// reassembled.
pub(crate) struct Transport {
    noise: TransportState,
    partial: Option<(u8, Vec<u8>)>,
}

impl Transport {
    pub(crate) fn new(hs: HandshakeState) -> Result<Self, LinkError> {
        Ok(Transport {
            noise: hs.into_transport_mode()?,
            partial: None,
        })
    }

    /// One message of `protocol`, in as many frames as it needs, each with
    /// its length in front.
    pub(crate) fn seal(&mut self, protocol: u8, message: &[u8]) -> Result<Vec<u8>, LinkError> {
        let mut out = Vec::with_capacity(message.len() + 64);
        let mut cipher = vec![0u8; MAX_FRAME];
        let mut rest = message;
        loop {
            let (chunk, tail) = rest.split_at(rest.len().min(MAX_CHUNK));
            rest = tail;
            let plain = Frame {
                protocol,
                more: !rest.is_empty(),
                chunk,
            }
            .encode()?;
            let n = self.noise.write_message(&plain, &mut cipher)?;
            out.extend_from_slice(&Frame::length_prefix(n)?);
            out.extend_from_slice(&cipher[..n]);
            if rest.is_empty() {
                return Ok(out);
            }
        }
    }

    /// Frames with the given flag bytes and chunks as they are, for tests
    /// of the receiver's checks.
    #[cfg(test)]
    pub(crate) fn seal_raw(&mut self, frames: &[(u8, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut cipher = vec![0u8; MAX_FRAME];
        for &(flag, chunk) in frames {
            let mut plain = vec![flag];
            plain.extend_from_slice(chunk);
            let n = self.noise.write_message(&plain, &mut cipher).unwrap();
            out.extend_from_slice(&(n as u16).to_be_bytes());
            out.extend_from_slice(&cipher[..n]);
        }
        out
    }

    /// Reads one frame's body: the whole message once its last frame is
    /// in, with its protocol.
    pub(crate) fn open(&mut self, body: &[u8]) -> Result<Option<(u8, Vec<u8>)>, LinkError> {
        let mut plain = vec![0u8; body.len()];
        let n = self.noise.read_message(body, &mut plain)?;
        let (&flag, chunk) = plain[..n].split_first().ok_or(LinkError::BadFrame)?;
        let have = self.partial.as_ref().map_or(0, |(_, bytes)| bytes.len());
        if have + chunk.len() > MAX_MESSAGE {
            return Err(LinkError::MessageTooLarge);
        }
        let (protocol, more) = Frame::read_flag(flag)?;
        match &mut self.partial {
            Some((started, bytes)) => {
                if *started != protocol {
                    return Err(LinkError::BadFrame);
                }
                bytes.extend_from_slice(chunk);
            }
            None => self.partial = Some((protocol, chunk.to_vec())),
        }
        if more {
            return Ok(None);
        }
        Ok(self.partial.take())
    }
}

/// A client's address plan: the addresses to try, in order.
pub(crate) struct Dialer {
    addresses: VecDeque<String>,
    current: Option<String>,
}

impl Dialer {
    pub(crate) fn new(addresses: &[String]) -> Self {
        Dialer {
            addresses: addresses.iter().cloned().collect(),
            current: None,
        }
    }

    /// The next address, now the current one.
    pub(crate) fn next(&mut self) -> Option<String> {
        self.current = self.addresses.pop_front();
        self.current.clone()
    }

    pub(crate) fn is_current(&self, address: &str) -> bool {
        self.current.as_deref() == Some(address)
    }
}

/// What a client does when an address's attempt fails: dial the next one,
/// or close, as [`CloseReason::Unreachable`] when it had a plan.
pub(crate) enum AfterFailure {
    Dial(String),
    Close(CloseReason),
}

pub(crate) fn after_failure(dialer: Option<&mut Dialer>, reason: CloseReason) -> AfterFailure {
    match dialer {
        None => AfterFailure::Close(reason),
        Some(dialer) => match dialer.next() {
            Some(address) => AfterFailure::Dial(address),
            None => AfterFailure::Close(CloseReason::Unreachable {
                last: Some(Box::new(reason)),
            }),
        },
    }
}

/// Why a dial failed, as a [`CloseReason`].
pub(crate) fn dial_failure(kind: std::io::ErrorKind) -> CloseReason {
    CloseReason::Error(LinkError::Io(kind.into()))
}

enum State {
    /// Client: waiting for `handle_dialed` on the current address.
    Dialing,
    /// Client: the first handshake message is sent; waiting for the reply.
    Initiating(HandshakeState),
    /// Server: waiting for the client's first handshake message.
    Responding(HandshakeState),
    /// Server: waiting for `authorize`.
    Authorizing {
        hs: HandshakeState,
        peer: [u8; KEY_LEN],
        first: Vec<u8>,
    },
    Open(Transport),
    Closed,
}

/// One link, client or server side: the `IK` handshake, then messages
/// both ways.
///
/// Whoever owns the transport drives it: bytes read go to
/// [`handle_input`](Connection::handle_input), the end of the stream to
/// [`handle_eof`](Connection::handle_eof), and
/// [`poll_output`](Connection::poll_output) is drained after every call,
/// in order:
///
/// * [`Output::Transmit`]: write these bytes to the transport;
/// * [`Output::Event`]: what happened (the handshake finished, a message
///   arrived, the link closed);
/// * [`Output::Dial`]: a client with an address plan asks for a transport
///   to this address (`host:port`). Close any transport already open, open
///   one to the address, and report how it went with
///   [`handle_dialed`](Connection::handle_dialed);
/// * [`Output::Timeout`]: wake at this instant and call
///   [`handle_timeout`](Connection::handle_timeout). This version keeps no
///   timers, so it is never emitted: the owner bounds each address's dial
///   and handshake itself (see [`Client::connect_timeout`](crate::Client::connect_timeout))
///   and reports one that runs out with
///   `handle_dialed(address, Err(ErrorKind::TimedOut))`.
///
/// After [`Event::Closed`] the owner shuts the transport down, once the
/// [`Output::Transmit`]s queued before it are written.
///
/// On the wire, after the handshake each Noise message is a frame whose
/// plaintext is a flag byte and a chunk of one message
/// ([`Frame`]): a message longer than [`MAX_CHUNK`] is split, and one
/// reassembled past [`MAX_MESSAGE`] closes the link. The flag byte's high
/// nibble is the message's protocol number, 0 to [`MAX_PROTOCOL`] (14):
/// [`send`](Connection::send) refuses 15 and up, and a frame that carries
/// 15, sets a reserved bit, or changes protocol mid-message closes the
/// link with [`LinkError::BadFrame`].
///
/// A client is made with [`Connection::client`] over a transport already
/// open, or with [`Connection::dial`] (or
/// [`Client::connect`](crate::Client::connect)) with an address plan. A
/// server is made with [`Connection::server`] (or
/// [`Incoming::accept`](crate::Incoming::accept)) once it has read the
/// client's mode byte, [`MODE_RECONNECT`].
pub struct Connection {
    state: State,
    profile: Profile,
    local: Arc<dyn StaticKey>,
    /// Client: the server's key. Server: the client's, once known.
    peer: Option<[u8; KEY_LEN]>,
    first: Vec<u8>,
    dialer: Option<Dialer>,
    frames: Frames,
    out: VecDeque<Output>,
}

impl Connection {
    /// Client, over a transport already open: queues the mode byte and the
    /// first handshake message, carrying `first` (encrypted) if given. A
    /// server that does not authorize the key sends nothing and closes,
    /// which is [`CloseReason::PeerClosed`] here.
    pub fn client(
        profile: &Profile,
        local: impl StaticKey,
        server_key: &[u8; KEY_LEN],
        first: Option<&[u8]>,
    ) -> Result<Connection, LinkError> {
        let mut c = Connection::new_client(profile, Arc::new(local), server_key, first, None)?;
        c.start_attempt();
        Ok(c)
    }

    /// Client, with an address plan: emits [`Output::Dial`] for each of
    /// `addresses` in turn, and moves to the next when a dial or a
    /// handshake fails (as the transport closing, a reply that does not
    /// decrypt, or `handle_dialed(…, Err(_))` during the handshake). When
    /// none is left it closes with [`CloseReason::Unreachable`]. A failure
    /// of the local key (a locked store) closes at once.
    pub fn dial(
        profile: &Profile,
        local: impl StaticKey,
        server_key: &[u8; KEY_LEN],
        addresses: &[String],
        first: Option<&[u8]>,
    ) -> Result<Connection, LinkError> {
        let dialer = Dialer::new(addresses);
        let mut c =
            Connection::new_client(profile, Arc::new(local), server_key, first, Some(dialer))?;
        c.dial_next(None);
        Ok(c)
    }

    fn new_client(
        profile: &Profile,
        local: Arc<dyn StaticKey>,
        server_key: &[u8; KEY_LEN],
        first: Option<&[u8]>,
        dialer: Option<Dialer>,
    ) -> Result<Connection, LinkError> {
        let first = first.unwrap_or(&[]);
        if first.len() > MAX_FIRST_MESSAGE {
            return Err(LinkError::FirstMessageTooLarge);
        }
        Ok(Connection {
            state: State::Dialing,
            profile: profile.clone(),
            local,
            peer: Some(*server_key),
            first: first.to_vec(),
            dialer,
            frames: Frames::default(),
            out: VecDeque::new(),
        })
    }

    /// Server, once the client's mode byte [`MODE_RECONNECT`] has been
    /// read: feed the bytes after it to
    /// [`handle_input`](Self::handle_input). The client's key comes as
    /// [`Event::Authorize`]; an unauthorized key gets no reply.
    pub fn server(profile: &Profile, local: impl StaticKey) -> Result<Connection, LinkError> {
        let local: Arc<dyn StaticKey> = Arc::new(local);
        let hs = ik_responder(profile, local.clone())?;
        Ok(Connection {
            state: State::Responding(hs),
            profile: profile.clone(),
            local,
            peer: None,
            first: Vec::new(),
            dialer: None,
            frames: Frames::default(),
            out: VecDeque::new(),
        })
    }

    /// The peer's static key: the server's for a client, the client's for a
    /// server once its handshake message is read.
    pub fn peer(&self) -> Option<[u8; KEY_LEN]> {
        self.peer
    }

    /// Whether the handshake has finished and the link is open.
    pub fn is_open(&self) -> bool {
        matches!(self.state, State::Open(_))
    }

    /// Whether the link has closed.
    pub fn is_closed(&self) -> bool {
        matches!(self.state, State::Closed)
    }

    /// Bytes read from the transport. What they cause comes out of
    /// [`poll_output`](Self::poll_output); a failure closes the link and
    /// is reported as [`Event::Closed`]. Only a call on a closed link is
    /// an error ([`LinkError::Closed`]). Bytes before a client's dial
    /// succeeds are ignored.
    pub fn handle_input(&mut self, bytes: &[u8]) -> Result<(), LinkError> {
        match self.state {
            State::Closed => return Err(LinkError::Closed),
            State::Dialing => return Ok(()),
            _ => {}
        }
        self.frames.push(bytes);
        self.process();
        Ok(())
    }

    /// The transport reached its end: the peer closed it. During a
    /// client's handshake with an address plan this moves to the next
    /// address; otherwise the link closes with
    /// [`CloseReason::PeerClosed`].
    pub fn handle_eof(&mut self) {
        match self.state {
            State::Closed | State::Dialing => {}
            State::Initiating(_) => self.attempt_failed(CloseReason::PeerClosed),
            _ => self.close(CloseReason::PeerClosed),
        }
    }

    /// Client with an address plan: how dialing `address` (the last
    /// [`Output::Dial`]) went. `Ok` starts the handshake on the new
    /// transport; `Err` moves to the next address. `Err` for the current
    /// address while its handshake runs (a timeout the owner keeps) also
    /// abandons it for the next. A report for any other address is
    /// ignored.
    pub fn handle_dialed(&mut self, address: &str, result: Result<(), std::io::ErrorKind>) {
        if !self.dialer.as_ref().is_some_and(|d| d.is_current(address)) {
            return;
        }
        match (&self.state, result) {
            (State::Dialing, Ok(())) => self.start_attempt(),
            (State::Dialing | State::Initiating(_), Err(kind)) => {
                self.attempt_failed(dial_failure(kind))
            }
            _ => {}
        }
    }

    /// Wakes the connection at `now`. This version keeps no timers, so it
    /// does nothing; see [`Connection`] for how the owner times out
    /// handshakes.
    pub fn handle_timeout(&mut self, now: Instant) {
        let _ = now;
    }

    /// The next thing the owner must do, if any.
    pub fn poll_output(&mut self) -> Option<Output> {
        self.out.pop_front()
    }

    /// Server: answers [`Event::Authorize`]. `true` sends the handshake's
    /// reply and the link is [`Event::Ready`]; `false` closes it with
    /// [`LinkError::Unauthorized`] and sends nothing.
    pub fn authorize(&mut self, allowed: bool) -> Result<(), LinkError> {
        let State::Authorizing { .. } = self.state else {
            return Err(match self.state {
                State::Closed => LinkError::Closed,
                _ => LinkError::NotReady,
            });
        };
        let State::Authorizing {
            mut hs,
            peer,
            first,
        } = std::mem::replace(&mut self.state, State::Closed)
        else {
            unreachable!("checked above")
        };
        if !allowed {
            self.state = State::Authorizing { hs, peer, first };
            self.close(CloseReason::Error(LinkError::Unauthorized));
            return Ok(());
        }
        // <- e, ee, se
        let mut buf = vec![0u8; MAX_FRAME];
        let reply = hs
            .write_message(&[], &mut buf)
            .map_err(LinkError::from)
            .and_then(|n| framed(&buf[..n]))
            .and_then(|frame| Ok((frame, Transport::new(hs)?)));
        match reply {
            Ok((frame, transport)) => {
                self.out.push_back(Output::Transmit(frame));
                self.state = State::Open(transport);
                self.event(Event::Ready { peer, first });
                self.process();
            }
            Err(e) => self.close(CloseReason::Error(e)),
        }
        Ok(())
    }

    /// Queues one message of `protocol` (0 to 14), in as many frames as it
    /// needs. Refused, leaving the link as it was: a protocol of 15 and up
    /// ([`LinkError::Protocol`]), a message over [`MAX_MESSAGE`]
    /// ([`LinkError::MessageTooLarge`]), before the handshake has finished
    /// ([`LinkError::NotReady`]) or after the link closed
    /// ([`LinkError::Closed`]).
    pub fn send(&mut self, protocol: u16, message: &[u8]) -> Result<(), LinkError> {
        let nibble = u8::try_from(protocol)
            .ok()
            .filter(|p| *p <= MAX_PROTOCOL)
            .ok_or(LinkError::Protocol(protocol))?;
        if message.len() > MAX_MESSAGE {
            return Err(LinkError::MessageTooLarge);
        }
        self.send_unchecked(nibble, message)
    }

    pub(crate) fn send_unchecked(&mut self, protocol: u8, message: &[u8]) -> Result<(), LinkError> {
        let transport = match &mut self.state {
            State::Open(transport) => transport,
            State::Closed => return Err(LinkError::Closed),
            _ => return Err(LinkError::NotReady),
        };
        match transport.seal(protocol, message) {
            Ok(bytes) => {
                self.out.push_back(Output::Transmit(bytes));
                Ok(())
            }
            Err(e) => {
                self.close(CloseReason::Error(e));
                Err(LinkError::Closed)
            }
        }
    }

    /// Raw frames, for tests of the receiver's checks.
    #[cfg(test)]
    pub(crate) fn send_raw_frames(&mut self, frames: &[(u8, &[u8])]) {
        let State::Open(transport) = &mut self.state else {
            panic!("not open")
        };
        let bytes = transport.seal_raw(frames);
        self.out.push_back(Output::Transmit(bytes));
    }

    /// Closes the link: [`Event::Closed`] with `reason` follows the
    /// output already queued. Nothing happens on a closed link.
    pub fn close(&mut self, reason: CloseReason) {
        if matches!(self.state, State::Closed) {
            return;
        }
        self.state = State::Closed;
        self.dialer = None;
        self.frames.clear();
        self.event(Event::Closed(reason));
    }

    fn event(&mut self, event: Event) {
        self.out.push_back(Output::Event(event));
    }

    /// Client: the mode byte and the first handshake message.
    fn start_attempt(&mut self) {
        let Some(server_key) = self.peer else { return };
        self.frames.clear();
        let attempt =
            ik_initiator(&self.profile, self.local.clone(), &server_key).and_then(|mut hs| {
                // -> mode, e, es, s, ss (+ first message)
                let mut buf = vec![0u8; MAX_FRAME];
                let n = hs.write_message(&self.first, &mut buf)?;
                let mut head = vec![MODE_RECONNECT];
                head.extend_from_slice(&framed(&buf[..n])?);
                Ok((hs, head))
            });
        match attempt {
            Ok((hs, head)) => {
                self.out.push_back(Output::Transmit(head));
                self.state = State::Initiating(hs);
            }
            // The local key failed (a locked store): every address would.
            Err(e) => self.close(CloseReason::Error(e)),
        }
    }

    fn attempt_failed(&mut self, reason: CloseReason) {
        match after_failure(self.dialer.as_mut(), reason) {
            AfterFailure::Dial(address) => {
                self.frames.clear();
                self.state = State::Dialing;
                self.out.push_back(Output::Dial(address));
            }
            AfterFailure::Close(reason) => self.close(reason),
        }
    }

    fn dial_next(&mut self, last: Option<CloseReason>) {
        match self.dialer.as_mut().and_then(Dialer::next) {
            Some(address) => {
                self.state = State::Dialing;
                self.out.push_back(Output::Dial(address));
            }
            None => self.close(CloseReason::Unreachable {
                last: last.map(Box::new),
            }),
        }
    }

    fn process(&mut self) {
        loop {
            let Some(body) = self.frames.next() else {
                return;
            };
            match std::mem::replace(&mut self.state, State::Closed) {
                State::Initiating(mut hs) => {
                    // <- e, ee, se
                    let mut buf = vec![0u8; MAX_FRAME];
                    let done = hs
                        .read_message(&body, &mut buf)
                        .map_err(LinkError::from)
                        .and_then(|_| Transport::new(hs));
                    match done {
                        Ok(transport) => {
                            self.state = State::Open(transport);
                            self.dialer = None;
                            let peer = self.peer.unwrap_or_default();
                            self.event(Event::Ready {
                                peer,
                                first: Vec::new(),
                            });
                        }
                        Err(e) => {
                            self.state = State::Dialing;
                            self.attempt_failed(CloseReason::Error(e));
                            return;
                        }
                    }
                }
                State::Responding(mut hs) => {
                    // -> e, es, s, ss (+ first message)
                    let mut buf = vec![0u8; MAX_FRAME];
                    let read = hs
                        .read_message(&body, &mut buf)
                        .map_err(LinkError::from)
                        .and_then(|n| Ok((n, remote_static(&hs)?)));
                    match read {
                        Ok((n, peer)) => {
                            self.peer = Some(peer);
                            self.state = State::Authorizing {
                                hs,
                                peer,
                                first: buf[..n].to_vec(),
                            };
                            self.event(Event::Authorize { peer });
                        }
                        Err(e) => {
                            self.state = State::Dialing;
                            self.close(CloseReason::Error(e));
                        }
                    }
                    return;
                }
                State::Open(mut transport) => {
                    let opened = transport.open(&body);
                    self.state = State::Open(transport);
                    match opened {
                        Ok(Some((protocol, bytes))) => self.event(Event::Message {
                            protocol: protocol.into(),
                            bytes,
                        }),
                        Ok(None) => {}
                        Err(e) => {
                            self.close(CloseReason::Error(e));
                            return;
                        }
                    }
                }
                other => {
                    // Authorizing: the client sends nothing more until the
                    // reply; keep the frame for after it.
                    self.state = other;
                    self.frames.unread(body);
                    return;
                }
            }
        }
    }
}
