//! Pairing offers: one pairing run's offer, its expiry and the one request
//! it holds, as a state machine that does no I/O and reads the caller's
//! clock.
//!
//! * [`Server::offer_pairing`](crate::Server::offer_pairing) makes an
//!   [`Offer`]: a fresh random offer lasting 1 to 300 seconds
//!   ([`timeout_secs`]), whose pairing link is [`Offer::url`].
//! * Each pairing request ([`libhardline_core::PairSession`]) is fed to the
//!   offer with [`Offer::handle_session_event`], under a session number the
//!   caller chooses. A request is held only with this offer, unexpired, and
//!   only while nothing else is held: that is the run's one attempt. Once
//!   the caller has written its ack ([`Offer::ack_written`]) the offer
//!   emits [`OfferEvent::Request`] with the device's name and the six
//!   pairing words, which the device shows too. Other requests are
//!   refused at once and do not count: a wrong offer, an expired one, a
//!   malformed request, or any request once one is held (`Busy`).
//! * [`Offer::hold_code`] holds a pasted device code instead (the
//!   fallback), with the same words from the code's key and the offer.
//! * [`Offer::accept`] answers the held request yes: the key is added to
//!   the authorized-keys file with the roles given and the device told
//!   `Added`. [`Offer::deny`] adds nothing and tells it `Refused`. Either
//!   way the run is over, and later requests with the offer are `Busy`.
//! * When the offer expires ([`Offer::handle_timeout`]) the run ends: a
//!   held request is told `Expired`, [`OfferEnd::Expired`] is emitted, and
//!   later requests with the offer are refused `Expired`.
//! * The device closing its session before the answer (its cancel, or a
//!   dropped connection) ends the run with [`OfferEnd::Cancelled`].
//! * [`Offer::close`] ends the offer for good (a new offer replaces it, or
//!   whoever asked for it went away): a held request is told `Refused`,
//!   and later requests get no reply, as with no offer at all.
//!
//! What the offer tells a held device ([`OfferOutput::Result`]) the caller
//! passes to that session's
//! [`PairSession::result`](libhardline_core::PairSession::result).

use std::collections::VecDeque;
use std::fmt;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use libhardline_core::PairEvent;
use libhardline_core::proto::{
    DeviceCode, KEY_LEN, OFFER_LEN, PairAck, PairRefusal, PairResult, PairingPayload,
    PairingStringError, Profile, WORD_COUNT, pairing_words,
};
pub use libhardline_core::{PAIR_TIMEOUT_DEFAULT_SECS, PAIR_TIMEOUT_MAX_SECS};

use crate::addresses::valid_name;
use crate::auth::{self, AddError, AuthEntry};

/// The timeout a caller was given for an offer, in seconds, checked:
/// [`PAIR_TIMEOUT_DEFAULT_SECS`] when none was given, else 1 to
/// [`PAIR_TIMEOUT_MAX_SECS`].
pub fn timeout_secs(given: Option<u16>) -> Result<u16, String> {
    match given {
        None => Ok(PAIR_TIMEOUT_DEFAULT_SECS),
        Some(secs) if (1..=PAIR_TIMEOUT_MAX_SECS).contains(&secs) => Ok(secs),
        Some(secs) => Err(format!(
            "a pairing offer lasts 1 to {PAIR_TIMEOUT_MAX_SECS} seconds, not {secs}"
        )),
    }
}

/// How a run ended without an answer, as [`OfferEvent::Ended`] says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OfferEnd {
    /// The offer expired.
    Expired,
    /// The device closed its held session before the answer.
    Cancelled,
    /// [`Offer::close`] ended it.
    Closed,
}

/// What happened to an [`Offer`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OfferEvent {
    /// A pairing request is held: show the words and ask the owner, then
    /// [`Offer::accept`] or [`Offer::deny`].
    Request {
        /// The six pairing words, as the device shows them.
        words: [&'static str; WORD_COUNT],
        /// The device's name, from its request.
        device: String,
        /// The device's new static key.
        key: [u8; KEY_LEN],
        /// The seconds left on the offer when it was held.
        expires_in_secs: u16,
    },
    /// The run ended without an answer.
    Ended(OfferEnd),
}

/// What an [`Offer`] asks of its owner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OfferOutput {
    /// Something happened.
    Event(OfferEvent),
    /// Send `result` on the held session numbered `session`, with
    /// [`PairSession::result`](libhardline_core::PairSession::result).
    Result {
        /// The session number given to [`Offer::handle_session_event`].
        session: u64,
        /// What to tell the device.
        result: PairResult,
    },
}

/// A held device code, as [`Offer::hold_code`] returns it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Held {
    /// The six pairing words.
    pub words: [&'static str; WORD_COUNT],
    /// The device's name.
    pub device: String,
    /// The device's static key.
    pub key: [u8; KEY_LEN],
    /// The seconds left on the offer.
    pub expires_in_secs: u16,
}

/// Why [`Offer::hold_code`] did not hold a code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HoldError {
    /// The offer was closed.
    Closed,
    /// The run is over: answered, expired or cancelled.
    Ended,
    /// A request is already held.
    Busy,
    /// The code did not read, or was made for another server.
    Code(PairingStringError),
}

impl fmt::Display for HoldError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HoldError::Closed => f.write_str("the pairing offer was closed"),
            HoldError::Ended => f.write_str("this pairing has ended"),
            HoldError::Busy => f.write_str("a pairing request is already waiting for an answer"),
            HoldError::Code(e) => write!(f, "that is not a valid device code: {e}"),
        }
    }
}

impl std::error::Error for HoldError {}

/// Why [`Offer::accept`] or [`Offer::deny`] failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnswerError {
    /// No request is held.
    NotHeld,
    /// The offer expired: the held device was told so, and the run is
    /// over.
    Expired,
    /// The name to add the key as is not 1 to 64 ASCII letters, digits,
    /// `.`, `_` or `-`. The device was told `Refused`; the run is over.
    BadName(String),
    /// The authorized-keys file refused the key. The device was told
    /// `Refused`; the run is over.
    Add(AddError),
}

impl fmt::Display for AnswerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AnswerError::NotHeld => f.write_str("no pairing request is waiting for an answer"),
            AnswerError::Expired => f.write_str("the pairing offer expired"),
            AnswerError::BadName(name) => write!(
                f,
                "'{name}' is not a valid name: use 1 to 64 letters, digits, '.', '_' or '-'"
            ),
            AnswerError::Add(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for AnswerError {}

/// What [`Offer::accept`] added.
#[derive(Debug, Clone, PartialEq)]
pub struct Accepted {
    /// The entry added to the authorized-keys file.
    pub entry: AuthEntry,
    /// The entry of the same name it replaced, if any: close its
    /// connections when its key differs.
    pub replaced: Option<AuthEntry>,
}

struct HeldRequest {
    key: [u8; KEY_LEN],
    device: String,
    /// The held session's number; `None` for a pasted device code.
    session: Option<u64>,
    /// The request's announcement, kept until its accepted ack is written
    /// ([`Offer::ack_written`]).
    unannounced: Option<Box<OfferEvent>>,
}

enum RunState {
    /// No request yet.
    Waiting,
    /// The run's one attempt.
    Held(HeldRequest),
    /// Answered, expired or cancelled: the run is over.
    Finished,
}

/// One pairing run's offer; see the [module](self). Made by
/// [`Server::offer_pairing`](crate::Server::offer_pairing).
pub struct Offer {
    profile: Profile,
    payload: PairingPayload,
    offer: [u8; OFFER_LEN],
    expires: Instant,
    state: RunState,
    closed: bool,
    auth_path: PathBuf,
    auth_header: String,
    out: VecDeque<OfferOutput>,
}

impl fmt::Debug for Offer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Offer")
            .field("payload", &self.payload)
            .field("expires", &self.expires)
            .field("closed", &self.closed)
            .finish_non_exhaustive()
    }
}

/// What [`Offer::new`] is made from.
pub(crate) struct OfferParts {
    pub profile: Profile,
    pub server_key: [u8; KEY_LEN],
    pub offer: [u8; OFFER_LEN],
    pub addresses: Vec<String>,
    pub auth_path: PathBuf,
    pub auth_header: String,
}

impl Offer {
    /// A run lasting `timeout` from `now`.
    pub(crate) fn new(parts: OfferParts, timeout: Duration, now: Instant) -> Offer {
        Offer {
            profile: parts.profile,
            payload: PairingPayload {
                server_key: parts.server_key,
                addresses: parts.addresses,
                offer: Some(parts.offer),
            },
            offer: parts.offer,
            expires: now + timeout,
            state: RunState::Waiting,
            closed: false,
            auth_path: parts.auth_path,
            auth_header: parts.auth_header,
            out: VecDeque::new(),
        }
    }

    /// The offer's random bytes.
    pub fn offer(&self) -> [u8; OFFER_LEN] {
        self.offer
    }

    /// The pairing link's payload: the server's key, the addresses and the
    /// offer.
    pub fn payload(&self) -> &PairingPayload {
        &self.payload
    }

    /// The pairing link as a URL in the profile's scheme.
    pub fn url(&self) -> Result<String, PairingStringError> {
        self.payload.url(&self.profile)
    }

    /// The pairing link as a bare pairing string.
    pub fn string(&self) -> Result<String, PairingStringError> {
        self.payload.encode(&self.profile)
    }

    /// When the offer expires.
    pub fn expires(&self) -> Instant {
        self.expires
    }

    /// The whole seconds left on the offer at `now`, rounded up.
    pub fn expires_in_secs(&self, now: Instant) -> u16 {
        let left = self.expires.saturating_duration_since(now).as_millis();
        u16::try_from(left.div_ceil(1000)).unwrap_or(u16::MAX)
    }

    /// Whether [`close`](Self::close) ended the offer.
    pub fn is_closed(&self) -> bool {
        self.closed
    }

    /// Whether the run is over: answered, expired, cancelled or closed.
    pub fn is_finished(&self) -> bool {
        self.closed || matches!(self.state, RunState::Finished)
    }

    /// Whether a request or a code is held, waiting for the answer.
    pub fn is_held(&self) -> bool {
        matches!(self.state, RunState::Held(_))
    }

    /// The next thing the owner must do, if any.
    pub fn poll_output(&mut self) -> Option<OfferOutput> {
        self.out.pop_front()
    }

    /// When to call [`handle_timeout`](Self::handle_timeout): the expiry,
    /// while the run is open.
    pub fn poll_timeout(&self) -> Option<Instant> {
        (!self.is_finished()).then_some(self.expires)
    }

    /// The clock reached `now`: at or after the expiry, an open run ends.
    /// A held device is told `Expired` and [`OfferEnd::Expired`] is
    /// emitted.
    pub fn handle_timeout(&mut self, now: Instant) {
        if self.is_finished() || now < self.expires {
            return;
        }
        log::info!("The pairing offer expired");
        self.finish(PairResult::Expired);
        self.event(OfferEvent::Ended(OfferEnd::Expired));
    }

    /// An event of the pairing request numbered `session` (a number the
    /// caller chooses, distinct for each open session) at `now`.
    ///
    /// For [`PairEvent::Request`] and [`PairEvent::Malformed`], returns the
    /// ack to pass to the session's
    /// [`ack`](libhardline_core::PairSession::ack), or `None` when the offer
    /// is closed: drop the session with no reply. Once an accepted ack is
    /// written, call [`ack_written`](Self::ack_written). For
    /// [`PairEvent::Ended`] returns `None`; the held session ending before
    /// the answer cancels the run.
    pub fn handle_session_event(
        &mut self,
        session: u64,
        event: &PairEvent,
        now: Instant,
    ) -> Option<PairAck> {
        match event {
            PairEvent::Request {
                device, key, offer, ..
            } => self.request(session, device, key, offer, now),
            PairEvent::Ended(_) => {
                self.session_ended(session);
                None
            }
            // Malformed (and any later event): refused as malformed.
            _ => (!self.closed).then_some(PairAck::Refused(PairRefusal::Malformed)),
        }
    }

    fn request(
        &mut self,
        session: u64,
        device: &str,
        key: &[u8; KEY_LEN],
        offer: &[u8; OFFER_LEN],
        now: Instant,
    ) -> Option<PairAck> {
        if self.closed {
            return None;
        }
        if *offer != self.offer {
            return Some(PairAck::Refused(PairRefusal::WrongOffer));
        }
        if now >= self.expires {
            return Some(PairAck::Refused(PairRefusal::Expired));
        }
        if !matches!(self.state, RunState::Waiting) {
            return Some(PairAck::Refused(PairRefusal::Busy));
        }
        let expires_in_secs = self.expires_in_secs(now);
        log::info!("Holding a pairing request from '{device}'");
        let announcement = OfferEvent::Request {
            words: self.words(key),
            device: device.to_string(),
            key: *key,
            expires_in_secs,
        };
        self.state = RunState::Held(HeldRequest {
            key: *key,
            device: device.to_string(),
            session: Some(session),
            unannounced: Some(Box::new(announcement)),
        });
        Some(PairAck::Accepted { expires_in_secs })
    }

    /// The accepted ack of session `session` has been written to its
    /// transport: the held request is announced with
    /// [`OfferEvent::Request`]. If writing it failed, end the session
    /// instead (its [`PairEvent::Ended`] to
    /// [`handle_session_event`](Self::handle_session_event)): the run then
    /// ends with only [`OfferEnd::Cancelled`].
    pub fn ack_written(&mut self, session: u64) {
        if let RunState::Held(held) = &mut self.state
            && held.session == Some(session)
            && let Some(event) = held.unannounced.take()
        {
            self.event(*event);
        }
    }

    fn session_ended(&mut self, session: u64) {
        if let RunState::Held(held) = &self.state
            && held.session == Some(session)
        {
            log::info!("The device cancelled its pairing request");
            self.state = RunState::Finished;
            self.event(OfferEvent::Ended(OfferEnd::Cancelled));
        }
    }

    /// Holds a pasted device code as the run's request at `now`, checked
    /// against the server's key: the words are those of the code's key and
    /// the offer. While it is held, pairing requests are `Busy`.
    pub fn hold_code(&mut self, code: &str, now: Instant) -> Result<Held, HoldError> {
        if self.closed {
            return Err(HoldError::Closed);
        }
        if matches!(self.state, RunState::Finished) || now >= self.expires {
            return Err(HoldError::Ended);
        }
        if matches!(self.state, RunState::Held(_)) {
            return Err(HoldError::Busy);
        }
        let code = DeviceCode::decode(&self.profile, code, &self.payload.server_key)
            .map_err(HoldError::Code)?;
        let held = Held {
            words: self.words(&code.key),
            device: code.name.clone(),
            key: code.key,
            expires_in_secs: self.expires_in_secs(now),
        };
        self.state = RunState::Held(HeldRequest {
            key: code.key,
            device: code.name,
            session: None,
            unannounced: None,
        });
        Ok(held)
    }

    /// The owner's yes to the held request, at `now`: adds its key to the
    /// authorized-keys file as `name` (else the device's own name), with
    /// `roles` (free text; libhardline knows no roles), replacing an entry
    /// of that name when `replace`, and tells the device `Added`. Within
    /// the offer's time only. The run is over whatever the outcome, except
    /// with [`AnswerError::NotHeld`]; on an error the device is told
    /// `Refused` (or `Expired`).
    ///
    /// An app that checks the roles itself and refuses them calls
    /// [`deny`](Self::deny) and reports its own error, which ends the run
    /// as an error here would.
    pub fn accept(
        &mut self,
        name: Option<&str>,
        roles: Vec<String>,
        replace: bool,
        now: Instant,
    ) -> Result<Accepted, AnswerError> {
        let held = self.take_held(now)?;
        let name = match name.map(str::trim) {
            Some(name) if !name.is_empty() => name.to_string(),
            _ => held.device.clone(),
        };
        if !valid_name(&name) {
            self.tell(&held, PairResult::Refused);
            return Err(AnswerError::BadName(name));
        }
        let entry = AuthEntry::new(&name, &held.key, roles);
        match auth::add(&self.auth_path, &self.auth_header, entry.clone(), replace) {
            Ok(replaced) => {
                log::info!("Added '{name}' ({})", entry.roles.join(", "));
                self.tell(&held, PairResult::Added);
                Ok(Accepted { entry, replaced })
            }
            Err(e) => {
                self.tell(&held, PairResult::Refused);
                Err(AnswerError::Add(e))
            }
        }
    }

    /// The owner's no to the held request, at `now`: nothing is added and
    /// the device is told `Refused`. The run is over.
    pub fn deny(&mut self, now: Instant) -> Result<(), AnswerError> {
        let held = self.take_held(now)?;
        log::info!("Pairing '{}' refused by the owner", held.device);
        self.tell(&held, PairResult::Refused);
        Ok(())
    }

    /// Ends the offer for good: a held device is told `Refused`, an open
    /// run emits [`OfferEnd::Closed`], and later requests get no reply.
    pub fn close(&mut self) {
        if self.closed {
            return;
        }
        let was_over = matches!(self.state, RunState::Finished);
        self.finish(PairResult::Refused);
        if !was_over {
            self.event(OfferEvent::Ended(OfferEnd::Closed));
        }
        self.closed = true;
    }

    fn take_held(&mut self, now: Instant) -> Result<HeldRequest, AnswerError> {
        if self.closed || !matches!(self.state, RunState::Held(_)) {
            return Err(AnswerError::NotHeld);
        }
        if now >= self.expires {
            self.finish(PairResult::Expired);
            return Err(AnswerError::Expired);
        }
        match std::mem::replace(&mut self.state, RunState::Finished) {
            RunState::Held(held) => Ok(held),
            _ => unreachable!("checked above"),
        }
    }

    /// Ends the run, telling a held device `result`.
    fn finish(&mut self, result: PairResult) {
        if let RunState::Held(held) = std::mem::replace(&mut self.state, RunState::Finished) {
            self.tell(&held, result);
        }
    }

    fn tell(&mut self, held: &HeldRequest, result: PairResult) {
        if let Some(session) = held.session {
            self.out.push_back(OfferOutput::Result { session, result });
        }
    }

    fn event(&mut self, event: OfferEvent) {
        self.out.push_back(OfferOutput::Event(event));
    }

    fn words(&self, key: &[u8; KEY_LEN]) -> [&'static str; WORD_COUNT] {
        pairing_words(&self.profile, &self.payload.server_key, &self.offer, key)
    }
}
