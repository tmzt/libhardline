//! The pairing request: a device asks a server with an open pairing offer
//! to add its key, as two state machines that do no I/O:
//! [`PairRequest`] on the device and [`PairSession`] on the server, one
//! request each.
//!
//! The device has the server's pairing link: its static key and the
//! offer. It makes a new static key `D` for this server and connects with
//! [`PAIR_PATTERN`](libhardline_proto::PAIR_PATTERN) (`NK`): the server's key is pinned from the link, so
//! only that server can read the request; the device has no static key in
//! this handshake. It opens with the mode byte [`MODE_PAIR`].
//!
//! 1. `-> e, es` carries a [`proto::PairRequest`]: `D`'s public key, the
//!    device's name and the offer.
//! 2. `<- e, ee` carries a [`PairAck`]: accepted (with the seconds left on
//!    the offer), or refused with a [`PairRefusal`].
//! 3. After an accepted ack both sides show the six
//!    [`pairing_words`] of the server's key, the offer and `D`. The
//!    connection stays open; the server sends one [`PairResult`], as one
//!    message of protocol 0, once the owner has answered. The device
//!    cancels by closing the connection.
//!
//! The NK handshake does not prove that the device holds `D`'s private
//! key; the owner's check of the words binds `D` to this request, and the
//! device's first `IK` connection afterwards proves the key.
//!
//! Which offers are valid, their timeouts and holding one request at a
//! time are the server's (libhardline-server), not these machines'.

use std::collections::VecDeque;
use std::sync::Arc;

use libhardline_proto::{
    self as proto, KEY_LEN, MAX_FRAME, MODE_PAIR, OFFER_LEN, PairAck, PairMessageError, PairResult,
    PairingPayload, Profile, WORD_COUNT, pairing_words,
};
use snow::HandshakeState;

use crate::connection::{
    AfterFailure, Dialer, Event, Output, Transport, after_failure, dial_failure,
};
use crate::error::{CloseReason, LinkError};
use crate::handshake::{Frames, framed, nk_initiator, nk_responder};
use crate::keys::StaticKey;

/// How long a pairing offer lasts by default, in seconds.
pub const PAIR_TIMEOUT_DEFAULT_SECS: u16 = 60;
/// The longest a pairing offer may last, in seconds.
pub const PAIR_TIMEOUT_MAX_SECS: u16 = 300;

/// A new random offer for a pairing link, from the OS random source.
pub fn generate_offer() -> Result<[u8; OFFER_LEN], LinkError> {
    let mut offer = [0u8; OFFER_LEN];
    getrandom::getrandom(&mut offer)
        .map_err(|e| LinkError::Io(std::io::Error::other(e.to_string())))?;
    Ok(offer)
}

enum RequestState {
    Dialing,
    Initiating(Box<HandshakeState>),
    Waiting(Transport),
    Closed,
}

/// The device's side of one pairing request. Driven as a
/// [`Connection`](crate::Connection) is (`handle_input`, `handle_eof`,
/// `handle_dialed`, `poll_output`); it emits [`Event::PairAck`], then for
/// an accepted request [`Event::Paired`], and closes with
/// [`CloseReason::Done`]. A server that is not taking requests closes the
/// connection with no reply.
pub struct PairRequest {
    state: RequestState,
    profile: Profile,
    server_key: [u8; KEY_LEN],
    offer: [u8; OFFER_LEN],
    device_key: [u8; KEY_LEN],
    message: Vec<u8>,
    dialer: Option<Dialer>,
    frames: Frames,
    out: VecDeque<Output>,
}

impl PairRequest {
    /// Over a transport already open: queues the mode byte and the request
    /// for the server whose key is `server_key`, with the link's `offer`,
    /// the device's new key `device_key` (`D`) and its name, as
    /// [`DeviceCode::valid_name`](proto::DeviceCode::valid_name) allows (a
    /// bad name is [`LinkError::Pairing`]).
    pub fn new(
        profile: &Profile,
        server_key: &[u8; KEY_LEN],
        offer: &[u8; OFFER_LEN],
        device_key: &[u8; KEY_LEN],
        device_name: &str,
    ) -> Result<PairRequest, LinkError> {
        let mut r = PairRequest::build(profile, server_key, offer, device_key, device_name, None)?;
        r.start_attempt();
        Ok(r)
    }

    /// With an address plan: the server, offer and addresses from a pairing
    /// link's `payload`. Emits [`Output::Dial`] for each address in turn and
    /// moves to the next when a dial or the handshake fails, as
    /// [`Connection::dial`](crate::Connection::dial) does. A payload with
    /// no offer (version 2) is [`LinkError::CannotPair`].
    pub fn dial(
        profile: &Profile,
        payload: &PairingPayload,
        device_key: &[u8; KEY_LEN],
        device_name: &str,
    ) -> Result<PairRequest, LinkError> {
        let offer = payload.offer.ok_or(LinkError::CannotPair)?;
        let dialer = Dialer::new(&payload.addresses);
        let mut r = PairRequest::build(
            profile,
            &payload.server_key,
            &offer,
            device_key,
            device_name,
            Some(dialer),
        )?;
        match r.dialer.as_mut().and_then(Dialer::next) {
            Some(address) => r.out.push_back(Output::Dial(address)),
            None => r.close(CloseReason::Unreachable { last: None }),
        }
        Ok(r)
    }

    fn build(
        profile: &Profile,
        server_key: &[u8; KEY_LEN],
        offer: &[u8; OFFER_LEN],
        device_key: &[u8; KEY_LEN],
        device_name: &str,
        dialer: Option<Dialer>,
    ) -> Result<PairRequest, LinkError> {
        let message = proto::PairRequest {
            device_key: *device_key,
            name: device_name.to_string(),
            offer: *offer,
        }
        .to_bytes()?;
        Ok(PairRequest {
            state: RequestState::Dialing,
            profile: profile.clone(),
            server_key: *server_key,
            offer: *offer,
            device_key: *device_key,
            message,
            dialer,
            frames: Frames::default(),
            out: VecDeque::new(),
        })
    }

    /// The six words both sides show once the request is accepted.
    pub fn words(&self) -> [&'static str; WORD_COUNT] {
        pairing_words(
            &self.profile,
            &self.server_key,
            &self.offer,
            &self.device_key,
        )
    }

    /// The server's static key, from the link.
    pub fn server_key(&self) -> [u8; KEY_LEN] {
        self.server_key
    }

    /// The device's new key, `D`.
    pub fn device_key(&self) -> [u8; KEY_LEN] {
        self.device_key
    }

    /// Whether the request has closed.
    pub fn is_closed(&self) -> bool {
        matches!(self.state, RequestState::Closed)
    }

    /// Bytes read from the transport; as
    /// [`Connection::handle_input`](crate::Connection::handle_input).
    pub fn handle_input(&mut self, bytes: &[u8]) -> Result<(), LinkError> {
        match self.state {
            RequestState::Closed => return Err(LinkError::Closed),
            RequestState::Dialing => return Ok(()),
            _ => {}
        }
        self.frames.push(bytes);
        self.process();
        Ok(())
    }

    /// The transport reached its end. Before the ack, with an address plan,
    /// this moves to the next address; otherwise the request closes with
    /// [`CloseReason::PeerClosed`] (after an accepted ack: the server ended
    /// the session without a result).
    pub fn handle_eof(&mut self) {
        match self.state {
            RequestState::Closed | RequestState::Dialing => {}
            RequestState::Initiating(_) => self.attempt_failed(CloseReason::PeerClosed),
            RequestState::Waiting(_) => self.close(CloseReason::PeerClosed),
        }
    }

    /// As [`Connection::handle_dialed`](crate::Connection::handle_dialed).
    pub fn handle_dialed(&mut self, address: &str, result: Result<(), std::io::ErrorKind>) {
        if !self.dialer.as_ref().is_some_and(|d| d.is_current(address)) {
            return;
        }
        match (&self.state, result) {
            (RequestState::Dialing, Ok(())) => self.start_attempt(),
            (RequestState::Dialing | RequestState::Initiating(_), Err(kind)) => {
                self.attempt_failed(dial_failure(kind))
            }
            _ => {}
        }
    }

    /// The next thing the owner must do, if any.
    pub fn poll_output(&mut self) -> Option<Output> {
        self.out.pop_front()
    }

    /// Cancels or ends the request: [`Event::Closed`] with `reason`
    /// follows the output already queued.
    pub fn close(&mut self, reason: CloseReason) {
        if matches!(self.state, RequestState::Closed) {
            return;
        }
        self.state = RequestState::Closed;
        self.dialer = None;
        self.frames.clear();
        self.out.push_back(Output::Event(Event::Closed(reason)));
    }

    fn start_attempt(&mut self) {
        self.frames.clear();
        let attempt = nk_initiator(&self.profile, &self.server_key).and_then(|mut hs| {
            // -> mode, e, es (+ request)
            let mut buf = vec![0u8; MAX_FRAME];
            let n = hs.write_message(&self.message, &mut buf)?;
            let mut head = vec![MODE_PAIR];
            head.extend_from_slice(&framed(&buf[..n])?);
            Ok((hs, head))
        });
        match attempt {
            Ok((hs, head)) => {
                self.out.push_back(Output::Transmit(head));
                self.state = RequestState::Initiating(Box::new(hs));
            }
            Err(e) => self.close(CloseReason::Error(e)),
        }
    }

    fn attempt_failed(&mut self, reason: CloseReason) {
        match after_failure(self.dialer.as_mut(), reason) {
            AfterFailure::Dial(address) => {
                self.frames.clear();
                self.state = RequestState::Dialing;
                self.out.push_back(Output::Dial(address));
            }
            AfterFailure::Close(reason) => self.close(reason),
        }
    }

    fn process(&mut self) {
        while let Some(body) = self.frames.next() {
            match std::mem::replace(&mut self.state, RequestState::Dialing) {
                RequestState::Initiating(mut hs) => {
                    // <- e, ee (+ ack)
                    let mut buf = vec![0u8; MAX_FRAME];
                    let read = hs
                        .read_message(&body, &mut buf)
                        .map_err(LinkError::from)
                        .and_then(|n| Ok(PairAck::from_bytes(&buf[..n])?))
                        .and_then(|ack| Ok((ack, Transport::new(*hs)?)));
                    match read {
                        Ok((ack, transport)) => {
                            self.dialer = None;
                            self.out.push_back(Output::Event(Event::PairAck(ack)));
                            match ack {
                                PairAck::Accepted { .. } => {
                                    self.state = RequestState::Waiting(transport)
                                }
                                PairAck::Refused(_) => {
                                    self.close(CloseReason::Done);
                                    return;
                                }
                            }
                        }
                        Err(e) => {
                            self.attempt_failed(CloseReason::Error(e));
                            return;
                        }
                    }
                }
                RequestState::Waiting(mut transport) => {
                    let opened = transport.open(&body);
                    self.state = RequestState::Waiting(transport);
                    match opened {
                        Ok(None) => {}
                        Ok(Some((0, bytes))) => {
                            match PairResult::from_bytes(&bytes) {
                                Ok(result) => {
                                    self.out.push_back(Output::Event(Event::Paired { result }));
                                    self.close(CloseReason::Done);
                                }
                                Err(e) => self.close(CloseReason::Error(e.into())),
                            }
                            return;
                        }
                        // The result is protocol 0; nothing else comes.
                        Ok(Some(_)) => {
                            self.close(CloseReason::Error(LinkError::BadFrame));
                            return;
                        }
                        Err(e) => {
                            self.close(CloseReason::Error(e));
                            return;
                        }
                    }
                }
                other => {
                    self.state = other;
                    return;
                }
            }
        }
    }
}

/// What a [`PairSession`] asks of its owner.
#[derive(Debug)]
#[non_exhaustive]
pub enum PairOutput {
    /// Write these bytes to the transport.
    Transmit(Vec<u8>),
    /// Something happened.
    Event(PairEvent),
}

/// What happened in a [`PairSession`].
#[derive(Debug)]
#[non_exhaustive]
pub enum PairEvent {
    /// The device's request. Check the offer, then answer with
    /// [`PairSession::ack`]; once accepted, show the words, and send the
    /// owner's answer with [`PairSession::result`].
    Request {
        /// The six pairing words of this server's key, the offer and
        /// `key`, as the device shows them.
        words: [&'static str; WORD_COUNT],
        /// The device's name.
        device: String,
        /// The device's new static key, `D`.
        key: [u8; KEY_LEN],
        /// The offer the device's link carried.
        offer: [u8; OFFER_LEN],
    },
    /// The request did not read: answer it with
    /// `ack(PairAck::Refused(PairRefusal::Malformed))`.
    Malformed(PairMessageError),
    /// The session is over: the result or a refusal was sent
    /// ([`CloseReason::Done`]), the device closed or sent something
    /// (its cancel), or the handshake failed.
    Ended(CloseReason),
}

enum SessionState {
    Reading(HandshakeState),
    Asking {
        hs: HandshakeState,
        readable: bool,
    },
    Held(Transport),
    /// Ended, or between states inside a method.
    Closed,
}

/// The server's side of one pairing request, made once the device's mode
/// byte [`MODE_PAIR`] has been read: it reads the request, emits
/// [`PairEvent::Request`], takes [`ack`](Self::ack) and then
/// [`result`](Self::result), and emits [`PairEvent::Ended`]. Dropping it
/// before the ack closes the connection with no reply, as a server with no
/// open offer does.
pub struct PairSession {
    state: SessionState,
    ended: bool,
    profile: Profile,
    server_key: [u8; KEY_LEN],
    frames: Frames,
    out: VecDeque<PairOutput>,
}

impl PairSession {
    /// The session for the server whose static key is `local`. Feed the
    /// bytes after the mode byte to [`handle_input`](Self::handle_input).
    pub fn new(profile: &Profile, local: impl StaticKey) -> Result<PairSession, LinkError> {
        let local: Arc<dyn StaticKey> = Arc::new(local);
        let server_key = local.public();
        Ok(PairSession {
            state: SessionState::Reading(nk_responder(profile, local)?),
            ended: false,
            profile: profile.clone(),
            server_key,
            frames: Frames::default(),
            out: VecDeque::new(),
        })
    }

    /// Whether the session is over.
    pub fn is_closed(&self) -> bool {
        self.ended
    }

    /// Bytes read from the transport. A failure ends the session, reported
    /// as [`PairEvent::Ended`]; only a call on an ended session is an
    /// error.
    pub fn handle_input(&mut self, bytes: &[u8]) -> Result<(), LinkError> {
        if self.ended {
            return Err(LinkError::Closed);
        }
        self.frames.push(bytes);
        self.process();
        Ok(())
    }

    /// The device closed the transport (its cancel, once accepted).
    pub fn handle_eof(&mut self) {
        self.close(CloseReason::PeerClosed);
    }

    /// The next thing the owner must do, if any.
    pub fn poll_output(&mut self) -> Option<PairOutput> {
        self.out.pop_front()
    }

    /// Answers the request in the second handshake message. After
    /// [`PairAck::Accepted`] the session is held for
    /// [`result`](Self::result); after a refusal it ends
    /// ([`CloseReason::Done`]). Before the request is read this is
    /// [`LinkError::NotReady`]; accepting a request that did not read is
    /// [`LinkError::Pairing`].
    pub fn ack(&mut self, ack: PairAck) -> Result<(), LinkError> {
        let readable = match &self.state {
            SessionState::Asking { readable, .. } => *readable,
            SessionState::Closed => return Err(LinkError::Closed),
            _ => return Err(LinkError::NotReady),
        };
        if !readable && matches!(ack, PairAck::Accepted { .. }) {
            return Err(LinkError::Pairing(PairMessageError::Malformed));
        }
        let SessionState::Asking { mut hs, .. } =
            std::mem::replace(&mut self.state, SessionState::Closed)
        else {
            unreachable!("checked above")
        };
        let mut buf = vec![0u8; MAX_FRAME];
        let reply = hs
            .write_message(&ack.to_bytes(), &mut buf)
            .map_err(LinkError::from)
            .and_then(|n| framed(&buf[..n]))
            .and_then(|frame| Ok((frame, Transport::new(hs)?)));
        match reply {
            Ok((frame, transport)) => {
                self.out.push_back(PairOutput::Transmit(frame));
                match ack {
                    PairAck::Accepted { .. } => {
                        self.state = SessionState::Held(transport);
                        self.process();
                    }
                    PairAck::Refused(_) => self.close(CloseReason::Done),
                }
            }
            Err(e) => self.close(CloseReason::Error(e)),
        }
        Ok(())
    }

    /// Tells the device how its accepted request ended, as one message of
    /// protocol 0, and ends the session ([`CloseReason::Done`]).
    pub fn result(&mut self, result: PairResult) -> Result<(), LinkError> {
        let transport = match &mut self.state {
            SessionState::Held(transport) => transport,
            SessionState::Closed => return Err(LinkError::Closed),
            _ => return Err(LinkError::NotReady),
        };
        match transport.seal(0, &result.to_bytes()) {
            Ok(bytes) => {
                self.out.push_back(PairOutput::Transmit(bytes));
                self.close(CloseReason::Done);
            }
            Err(e) => self.close(CloseReason::Error(e)),
        }
        Ok(())
    }

    /// Ends the session: [`PairEvent::Ended`] with `reason` follows the
    /// output already queued.
    pub fn close(&mut self, reason: CloseReason) {
        if self.ended {
            return;
        }
        self.ended = true;
        self.state = SessionState::Closed;
        self.frames.clear();
        self.out
            .push_back(PairOutput::Event(PairEvent::Ended(reason)));
    }

    fn process(&mut self) {
        while let Some(body) = self.frames.next() {
            match std::mem::replace(&mut self.state, SessionState::Closed) {
                SessionState::Reading(mut hs) => {
                    // -> e, es (+ request)
                    let mut buf = vec![0u8; MAX_FRAME];
                    match hs.read_message(&body, &mut buf) {
                        Ok(n) => {
                            let request = proto::PairRequest::from_bytes(&buf[..n]);
                            self.state = SessionState::Asking {
                                hs,
                                readable: request.is_ok(),
                            };
                            let event = match request {
                                Ok(r) => PairEvent::Request {
                                    words: pairing_words(
                                        &self.profile,
                                        &self.server_key,
                                        &r.offer,
                                        &r.device_key,
                                    ),
                                    device: r.name,
                                    key: r.device_key,
                                    offer: r.offer,
                                },
                                Err(e) => PairEvent::Malformed(e),
                            };
                            self.out.push_back(PairOutput::Event(event));
                        }
                        Err(e) => self.close(CloseReason::Error(e.into())),
                    }
                    return;
                }
                SessionState::Held(mut transport) => {
                    // The device sends nothing on a held session: anything
                    // it sends ends it, as its closing does.
                    let opened = transport.open(&body);
                    self.state = SessionState::Held(transport);
                    match opened {
                        Ok(None) => {}
                        Ok(Some(_)) => {
                            self.close(CloseReason::Error(LinkError::BadFrame));
                            return;
                        }
                        Err(e) => {
                            self.close(CloseReason::Error(e));
                            return;
                        }
                    }
                }
                other => {
                    // Asking: the device sends nothing before the ack.
                    self.state = other;
                    self.frames.unread(body);
                    return;
                }
            }
        }
    }
}
