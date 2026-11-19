//! The server's pairing offers, end to end in memory: a core
//! `PairRequest` against a core `PairSession` fed to an [`Offer`], the
//! owner's answer, the authorized-keys file, and a core `Connection`
//! reconnecting. The clock is set by hand.
//!
//! The pair-mode cases are those of the first user's daemon tests, one for
//! one: each test's name says which.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use libhardline_core::proto::{
    DeviceCode, KEY_LEN, OFFER_LEN, PairAck, PairMessageError, PairRefusal, PairResult,
    PairingPayload, PairingStringError, Profile, pairing_words,
};
use libhardline_core::{
    CloseReason, Connection, Event, Incoming, LinkError, Output, PairEvent, PairOutput,
    PairRequest, PairSession, StaticKeypair, generate_keypair,
};

use crate::auth::format_key;
use crate::pair_mode::{AnswerError, HoldError, Offer, OfferEnd, OfferEvent, OfferOutput};
use crate::{AddError, AddressPolicy, AuthFile, Server, ServerError, timeout_secs};

const HEADER: &str = "# The clients paired with this test server.\n";
const ADDRESS: &str = "127.0.0.1:7347";

fn profile() -> Profile {
    Profile::builder().url_scheme("hltest").build().unwrap()
}

struct Env {
    dir: tempfile::TempDir,
    server: Server,
    /// The open pairing sessions, by number.
    sessions: HashMap<u64, Session>,
    next: u64,
}

/// A device's pairing request and the server's session for it.
struct Session {
    phone: PairRequest,
    session: PairSession,
}

/// What a device saw of its request.
struct Phone {
    key: StaticKeypair,
    /// The session number, while the session is open.
    id: u64,
    /// The server's ack; `None` when the server dropped it unanswered.
    ack: Option<PairAck>,
}

fn builder(dir: &std::path::Path) -> crate::ServerBuilder {
    Server::builder()
        .profile(profile())
        .key_file(dir.join("state/link.key"))
        .authorized_keys(dir.join("state/authorized.toml"))
        .auth_header(HEADER)
        .addresses(AddressPolicy::Fixed(vec![ADDRESS.to_string()]))
}

fn start() -> Env {
    let dir = tempfile::tempdir().unwrap();
    let server = builder(dir.path()).build().unwrap();
    Env {
        dir,
        server,
        sessions: HashMap::new(),
        next: 1,
    }
}

impl Env {
    fn auth_path(&self) -> std::path::PathBuf {
        self.dir.path().join("state/authorized.toml")
    }

    fn auth(&self) -> AuthFile {
        AuthFile::load(&self.auth_path()).unwrap()
    }

    fn has_key(&self, key: &[u8; KEY_LEN]) -> bool {
        self.auth_path().exists() && self.auth().find_key(key).is_some()
    }

    fn offer(&self, secs: u64, now: Instant) -> Offer {
        self.server
            .offer_pairing(Duration::from_secs(secs), vec![ADDRESS.to_string()], now)
            .unwrap()
    }

    /// A device with a new key asks `offer` with the offer bytes `bytes`,
    /// as `name`, at `now`.
    fn request(
        &mut self,
        offer: &mut Offer,
        name: &str,
        bytes: [u8; OFFER_LEN],
        now: Instant,
    ) -> Phone {
        self.request_with(offer, name, bytes, now, true)
    }

    /// [`Env::request`], where writing the server's reply fails unless
    /// `writes`: the session then ends, as the adapter ends it.
    fn request_with(
        &mut self,
        offer: &mut Offer,
        name: &str,
        bytes: [u8; OFFER_LEN],
        now: Instant,
        writes: bool,
    ) -> Phone {
        let key = generate_keypair().unwrap();
        let profile = profile();
        let mut phone = PairRequest::new(
            &profile,
            &self.server.public_key(),
            &bytes,
            &key.public,
            name,
        )
        .unwrap();
        let Some(Output::Transmit(head)) = phone.poll_output() else {
            panic!("the request's first bytes");
        };
        let Incoming::Pair(mut session) =
            Incoming::accept(&profile, self.server.static_key(), head[0]).unwrap()
        else {
            panic!("a pairing session");
        };
        session.handle_input(&head[1..]).unwrap();
        let id = self.next;
        self.next += 1;
        let mut answered = false;
        while let Some(output) = session.poll_output() {
            match output {
                PairOutput::Event(event) => {
                    if let Some(ack) = offer.handle_session_event(id, &event, now) {
                        session.ack(ack).unwrap();
                        answered = true;
                    }
                }
                PairOutput::Transmit(bytes) if writes => {
                    phone.handle_input(&bytes).unwrap();
                    offer.ack_written(id);
                }
                PairOutput::Transmit(_) => {
                    // The write failed: the adapter ends the session.
                    session.handle_eof();
                    answered = false;
                }
                _ => unreachable!(),
            }
        }
        let mut ack = None;
        if answered {
            while let Some(output) = phone.poll_output() {
                if let Output::Event(Event::PairAck(a)) = output {
                    ack = Some(a);
                    break;
                }
            }
        }
        if matches!(ack, Some(PairAck::Accepted { .. })) {
            self.sessions.insert(id, Session { phone, session });
        }
        Phone { key, id, ack }
    }

    /// Carries out the offer's outputs: results go to their sessions (and
    /// on to their devices). Returns the events.
    fn pump(&mut self, offer: &mut Offer, now: Instant) -> Vec<OfferEvent> {
        let mut events = Vec::new();
        while let Some(output) = offer.poll_output() {
            match output {
                OfferOutput::Event(event) => events.push(event),
                OfferOutput::Result { session, result } => {
                    let s = self.sessions.get_mut(&session).expect("an open session");
                    s.session.result(result).unwrap();
                    while let Some(output) = s.session.poll_output() {
                        match output {
                            PairOutput::Transmit(bytes) => s.phone.handle_input(&bytes).unwrap(),
                            PairOutput::Event(event) => {
                                assert!(matches!(event, PairEvent::Ended(CloseReason::Done)));
                                assert!(offer.handle_session_event(session, &event, now).is_none());
                            }
                            _ => unreachable!(),
                        }
                    }
                }
            }
        }
        events
    }

    /// The result the device of session `id` was told, if any.
    fn result_of(&mut self, id: u64) -> Option<PairResult> {
        let s = self.sessions.get_mut(&id)?;
        while let Some(output) = s.phone.poll_output() {
            if let Output::Event(Event::Paired { result }) = output {
                return Some(result);
            }
        }
        None
    }

    /// The device of session `id` closes its connection (its cancel).
    fn cancel(&mut self, offer: &mut Offer, id: u64, now: Instant) {
        let mut s = self.sessions.remove(&id).unwrap();
        s.session.handle_eof();
        while let Some(output) = s.session.poll_output() {
            if let PairOutput::Event(event) = output {
                assert!(offer.handle_session_event(id, &event, now).is_none());
            }
        }
    }

    /// A device with `key` connects with IK, carrying `first`: whether the
    /// server authorizes it and the handshake finishes.
    fn reconnect(&self, key: &StaticKeypair, first: &[u8]) -> bool {
        let profile = profile();
        let mut client = Connection::client(
            &profile,
            key.clone(),
            &self.server.public_key(),
            Some(first),
        )
        .unwrap();
        let Some(Output::Transmit(head)) = client.poll_output() else {
            panic!("the client's first bytes");
        };
        let Incoming::Link(mut conn) =
            Incoming::accept(&profile, self.server.static_key(), head[0]).unwrap()
        else {
            panic!("a link");
        };
        conn.handle_input(&head[1..]).unwrap();
        let mut ready = false;
        while let Some(output) = conn.poll_output() {
            match output {
                Output::Event(Event::Authorize { peer }) => {
                    assert_eq!(peer, key.public);
                    let entry = self.server.authorize(&peer);
                    conn.authorize(entry.is_some()).unwrap();
                }
                Output::Event(Event::Ready { peer, first: got }) => {
                    assert_eq!(peer, key.public);
                    assert_eq!(got, first);
                }
                Output::Transmit(bytes) => client.handle_input(&bytes).unwrap(),
                Output::Event(Event::Closed(reason)) => {
                    assert!(
                        matches!(reason, CloseReason::Error(LinkError::Unauthorized)),
                        "{reason:?}"
                    );
                    return false;
                }
                other => panic!("{other:?}"),
            }
        }
        while let Some(output) = client.poll_output() {
            if let Output::Event(Event::Ready { peer, .. }) = output {
                assert_eq!(peer, self.server.public_key());
                ready = true;
            }
        }
        ready
    }
}

fn roles(roles: &[&str]) -> Vec<String> {
    roles.iter().map(|r| r.to_string()).collect()
}

// The daemon's pair-mode cases.

#[test]
fn a_request_with_the_offer_is_added_only_after_yes() {
    let mut env = start();
    let t0 = Instant::now();
    let mut offer = env.offer(60, t0);
    assert_eq!(offer.expires_in_secs(t0), 60);
    let bytes = offer.offer();

    let now = t0 + Duration::from_millis(1500);
    let phone = env.request(&mut offer, "s23", bytes, now);
    let Some(PairAck::Accepted { expires_in_secs }) = phone.ack else {
        panic!("refused: {:?}", phone.ack);
    };
    assert_eq!(expires_in_secs, 59);

    // Both sides show the same six words; nothing is written yet.
    let events = env.pump(&mut offer, now);
    let words = pairing_words(
        &profile(),
        &env.server.public_key(),
        &bytes,
        &phone.key.public,
    );
    assert_eq!(
        events,
        vec![OfferEvent::Request {
            words,
            device: "s23".to_string(),
            key: phone.key.public,
            expires_in_secs: 59,
        }]
    );
    assert_eq!(env.sessions[&phone.id].phone.words(), words);
    assert!(!env.has_key(&phone.key.public));
    assert!(!env.reconnect(&phone.key, b"hello"));

    let accepted = offer
        .accept(None, roles(&["companion"]), false, now)
        .unwrap();
    assert_eq!(accepted.entry.name, "s23");
    assert_eq!(accepted.entry.roles, roles(&["companion"]));
    assert_eq!(accepted.replaced, None);
    assert!(env.pump(&mut offer, now).is_empty());
    assert_eq!(env.result_of(phone.id), Some(PairResult::Added));
    assert!(env.has_key(&phone.key.public));
    let text = std::fs::read_to_string(env.auth_path()).unwrap();
    assert!(text.starts_with(HEADER), "{text}");

    // The device then connects with IK, and the server authorizes it.
    assert!(env.reconnect(&phone.key, b"hello"));
    let entry = env.server.authorize(&phone.key.public).unwrap();
    assert!(entry.has_role("companion"));

    // The run is over: another request is refused.
    let again = env.request(&mut offer, "t3", bytes, now);
    assert_eq!(again.ack, Some(PairAck::Refused(PairRefusal::Busy)));
}

#[test]
fn no_adds_nothing_and_ends_the_run() {
    let mut env = start();
    let now = Instant::now();
    let mut offer = env.offer(60, now);
    let bytes = offer.offer();
    let phone = env.request(&mut offer, "s23", bytes, now);
    assert_eq!(env.pump(&mut offer, now).len(), 1);

    offer.deny(now).unwrap();
    assert!(env.pump(&mut offer, now).is_empty());
    assert_eq!(env.result_of(phone.id), Some(PairResult::Refused));
    assert!(!env.has_key(&phone.key.public));
    assert!(!env.auth_path().exists());

    // One attempt per run: no second answer, no second request.
    assert_eq!(
        offer.accept(None, roles(&["companion"]), false, now),
        Err(AnswerError::NotHeld)
    );
    assert_eq!(offer.deny(now), Err(AnswerError::NotHeld));
    let again = env.request(&mut offer, "s23", bytes, now);
    assert_eq!(again.ack, Some(PairAck::Refused(PairRefusal::Busy)));
    assert!(!env.auth_path().exists());
    assert!(!env.reconnect(&phone.key, b""));
}

#[test]
fn the_offer_expiring_drops_a_held_request() {
    let mut env = start();
    let t0 = Instant::now();
    let mut offer = env.offer(1, t0);
    assert_eq!(offer.expires_in_secs(t0), 1);
    assert_eq!(offer.poll_timeout(), Some(t0 + Duration::from_secs(1)));
    let bytes = offer.offer();
    let phone = env.request(&mut offer, "s23", bytes, t0);
    assert_eq!(phone.ack, Some(PairAck::Accepted { expires_in_secs: 1 }));
    env.pump(&mut offer, t0);

    // Not yet.
    offer.handle_timeout(t0 + Duration::from_millis(999));
    assert!(env.pump(&mut offer, t0).is_empty());
    let late = t0 + Duration::from_secs(1);
    offer.handle_timeout(late);
    assert_eq!(
        env.pump(&mut offer, late),
        vec![OfferEvent::Ended(OfferEnd::Expired)]
    );
    assert_eq!(env.result_of(phone.id), Some(PairResult::Expired));
    assert_eq!(offer.poll_timeout(), None);
    // Once only.
    offer.handle_timeout(late + Duration::from_secs(5));
    assert!(env.pump(&mut offer, late).is_empty());

    // A yes after expiry adds nothing; the offer is refused as expired.
    assert_eq!(
        offer.accept(None, roles(&["companion"]), false, late),
        Err(AnswerError::NotHeld)
    );
    let refused = env.request(&mut offer, "t3", bytes, late);
    assert_eq!(refused.ack, Some(PairAck::Refused(PairRefusal::Expired)));
    assert!(!env.has_key(&phone.key.public));
    assert!(!env.auth_path().exists());
}

#[test]
fn an_expired_offer_with_nothing_held_is_refused() {
    let mut env = start();
    let t0 = Instant::now();
    let mut offer = env.offer(1, t0);
    let late = t0 + Duration::from_secs(1);
    offer.handle_timeout(late);
    assert_eq!(
        env.pump(&mut offer, late),
        vec![OfferEvent::Ended(OfferEnd::Expired)]
    );
    let bytes = offer.offer();
    let refused = env.request(&mut offer, "s23", bytes, late);
    assert_eq!(refused.ack, Some(PairAck::Refused(PairRefusal::Expired)));
    assert!(!env.auth_path().exists());
}

#[test]
fn a_yes_after_the_expiry_before_its_timer_adds_nothing() {
    let mut env = start();
    let t0 = Instant::now();
    let mut offer = env.offer(1, t0);
    let bytes = offer.offer();
    let phone = env.request(&mut offer, "s23", bytes, t0);
    env.pump(&mut offer, t0);
    let late = t0 + Duration::from_secs(2);
    assert_eq!(
        offer.accept(None, roles(&["companion"]), false, late),
        Err(AnswerError::Expired)
    );
    assert!(env.pump(&mut offer, late).is_empty());
    assert_eq!(env.result_of(phone.id), Some(PairResult::Expired));
    assert!(offer.is_finished());
    assert!(!env.auth_path().exists());
}

#[test]
fn the_phone_cancelling_or_dropping_ends_the_run() {
    let mut env = start();
    let now = Instant::now();
    let mut offer = env.offer(60, now);
    let bytes = offer.offer();
    let phone = env.request(&mut offer, "s23", bytes, now);
    env.pump(&mut offer, now);
    // Cancel on the phone closes its session.
    env.cancel(&mut offer, phone.id, now);
    assert_eq!(
        env.pump(&mut offer, now),
        vec![OfferEvent::Ended(OfferEnd::Cancelled)]
    );
    assert_eq!(
        offer.accept(None, roles(&["companion"]), false, now),
        Err(AnswerError::NotHeld)
    );
    assert!(!env.has_key(&phone.key.public));
    let again = env.request(&mut offer, "s23", bytes, now);
    assert_eq!(again.ack, Some(PairAck::Refused(PairRefusal::Busy)));
    assert!(!env.auth_path().exists());
}

#[test]
fn a_failed_ack_write_reads_as_a_cancel_with_no_announcement() {
    let mut env = start();
    let now = Instant::now();
    let mut offer = env.offer(60, now);
    let bytes = offer.offer();
    let phone = env.request_with(&mut offer, "s23", bytes, now, false);
    assert_eq!(phone.ack, None);
    // Only the cancel, as when the daemon's reply could not be written.
    assert_eq!(
        env.pump(&mut offer, now),
        vec![OfferEvent::Ended(OfferEnd::Cancelled)]
    );
    assert_eq!(offer.deny(now), Err(AnswerError::NotHeld));
    let again = env.request(&mut offer, "s23", bytes, now);
    assert_eq!(again.ack, Some(PairAck::Refused(PairRefusal::Busy)));
    // A late or repeated report announces nothing.
    offer.ack_written(phone.id);
    offer.ack_written(again.id);
    assert!(env.pump(&mut offer, now).is_empty());
    assert!(!env.auth_path().exists());
}

#[test]
fn the_request_is_announced_once_its_ack_is_written() {
    let mut env = start();
    let now = Instant::now();
    let mut offer = env.offer(60, now);
    let bytes = offer.offer();
    let phone = env.request(&mut offer, "s23", bytes, now);
    assert_eq!(env.pump(&mut offer, now).len(), 1);
    // Once only.
    offer.ack_written(phone.id);
    assert!(env.pump(&mut offer, now).is_empty());
}

#[test]
fn refused_requests_do_not_count_and_a_held_one_makes_others_busy() {
    let mut env = start();
    let now = Instant::now();
    let mut offer = env.offer(60, now);
    let bytes = offer.offer();

    // An offer from another run, or none at all: refused, not counted.
    let mut wrong = bytes;
    wrong[0] ^= 1;
    let refused = env.request(&mut offer, "mallory", wrong, now);
    assert_eq!(refused.ack, Some(PairAck::Refused(PairRefusal::WrongOffer)));
    let refused = env.request(&mut offer, "mallory", [0; OFFER_LEN], now);
    assert_eq!(refused.ack, Some(PairAck::Refused(PairRefusal::WrongOffer)));
    // A request that does not read: refused as malformed, not counted.
    let malformed = PairEvent::Malformed(PairMessageError::Malformed);
    assert_eq!(
        offer.handle_session_event(99, &malformed, now),
        Some(PairAck::Refused(PairRefusal::Malformed))
    );
    assert!(env.pump(&mut offer, now).is_empty());

    // The run's attempt is still open.
    let phone = env.request(&mut offer, "s23", bytes, now);
    assert!(matches!(phone.ack, Some(PairAck::Accepted { .. })));
    let events = env.pump(&mut offer, now);
    assert!(
        matches!(&events[..], [OfferEvent::Request { device, .. }] if device == "s23"),
        "{events:?}"
    );

    // While it is held, any other request is busy, even with the offer.
    let other = env.request(&mut offer, "t3", bytes, now);
    assert_eq!(other.ack, Some(PairAck::Refused(PairRefusal::Busy)));
    assert!(env.pump(&mut offer, now).is_empty());

    let accepted = offer
        .accept(Some(" phone "), roles(&["harness"]), false, now)
        .unwrap();
    assert_eq!(accepted.entry.name, "phone");
    env.pump(&mut offer, now);
    assert_eq!(env.result_of(phone.id), Some(PairResult::Added));
    let file = env.auth();
    assert_eq!(file.clients.len(), 1);
    assert_eq!(
        file.find_name("phone").unwrap().key,
        format_key(&phone.key.public)
    );
    assert_eq!(file.find_name("phone").unwrap().roles, roles(&["harness"]));
    assert!(file.find_key(&other.key.public).is_none());
}

#[test]
fn without_an_open_offer_a_request_gets_no_reply() {
    let mut env = start();
    let now = Instant::now();
    let mut offer = env.offer(60, now);
    let bytes = offer.offer();
    // Closing a run with nothing held tells nobody but the owner.
    offer.close();
    assert_eq!(
        env.pump(&mut offer, now),
        vec![OfferEvent::Ended(OfferEnd::Closed)]
    );
    assert!(offer.is_closed());
    assert_eq!(offer.poll_timeout(), None);
    let dropped = env.request(&mut offer, "s23", bytes, now);
    assert_eq!(dropped.ack, None);
    let malformed = PairEvent::Malformed(PairMessageError::Malformed);
    assert_eq!(offer.handle_session_event(99, &malformed, now), None);
    assert!(matches!(
        offer.hold_code("anything", now),
        Err(HoldError::Closed)
    ));
    assert!(!env.auth_path().exists());
}

#[test]
fn each_run_has_a_fresh_offer_and_replaces_the_last() {
    let mut env = start();
    let now = Instant::now();
    let mut one = env.offer(60, now);
    let mut two = env.offer(60, now);
    assert_ne!(one.offer(), two.offer());

    // The first run holds a request when the second replaces it.
    let held = {
        let bytes = one.offer();
        env.request(&mut one, "s23", bytes, now)
    };
    env.pump(&mut one, now);
    one.close();
    assert_eq!(
        env.pump(&mut one, now),
        vec![OfferEvent::Ended(OfferEnd::Closed)]
    );
    assert_eq!(env.result_of(held.id), Some(PairResult::Refused));
    // The first run cannot answer any more.
    assert_eq!(
        one.accept(None, roles(&["companion"]), false, now),
        Err(AnswerError::NotHeld)
    );

    let stale = {
        let bytes = one.offer();
        env.request(&mut two, "s23", bytes, now)
    };
    assert_eq!(stale.ack, Some(PairAck::Refused(PairRefusal::WrongOffer)));
    let fresh = {
        let bytes = two.offer();
        env.request(&mut two, "s23", bytes, now)
    };
    assert!(matches!(fresh.ack, Some(PairAck::Accepted { .. })));
    assert_eq!(env.pump(&mut two, now).len(), 1);
    assert!(!env.auth_path().exists());

    // A finished run closes with no event.
    two.deny(now).unwrap();
    env.pump(&mut two, now);
    two.close();
    assert!(env.pump(&mut two, now).is_empty());
}

#[test]
fn the_timeout_is_1_to_300_seconds() {
    for bad in [0, 301, 3600] {
        let message = timeout_secs(Some(bad)).unwrap_err();
        assert!(message.contains("1 to 300"), "{message}");
    }
    assert_eq!(timeout_secs(None), Ok(60));
    assert_eq!(timeout_secs(Some(300)), Ok(300));
    assert_eq!(timeout_secs(Some(1)), Ok(1));

    let env = start();
    let now = Instant::now();
    for bad in [
        Duration::ZERO,
        Duration::from_millis(999),
        Duration::from_secs(301),
    ] {
        assert_eq!(
            env.server.offer_pairing(bad, Vec::new(), now).unwrap_err(),
            ServerError::BadTimeout(bad)
        );
    }
    assert_eq!(env.offer(300, now).expires_in_secs(now), 300);
    assert_eq!(env.offer(1, now).expires_in_secs(now), 1);
    // Rounded up to whole seconds.
    let offer = env.offer(60, now);
    assert_eq!(
        offer.expires_in_secs(now + Duration::from_millis(59_001)),
        1
    );
    assert_eq!(offer.expires_in_secs(now + Duration::from_secs(60)), 0);
    assert_eq!(offer.expires_in_secs(now + Duration::from_secs(90)), 0);
}

#[test]
fn the_device_code_fallback_asks_for_yes_with_the_words() {
    let mut env = start();
    let now = Instant::now();
    let mut offer = env.offer(60, now);
    let bytes = offer.offer();
    let server = env.server.public_key();
    let profile = profile();

    // A foreign code and a mistyped one don't count.
    let other = generate_keypair().unwrap();
    let key = generate_keypair().unwrap();
    let code = |server: &[u8; KEY_LEN]| {
        DeviceCode {
            key: key.public,
            name: "s23".to_string(),
        }
        .encode(&profile, server)
        .unwrap()
    };
    assert_eq!(
        offer.hold_code(&code(&other.public), now),
        Err(HoldError::Code(PairingStringError::BadChecksum))
    );
    assert!(matches!(
        offer.hold_code("not a code", now),
        Err(HoldError::Code(_))
    ));
    assert!(!offer.is_held());

    let held = offer
        .hold_code(&format!(" {}\n", code(&server)), now)
        .unwrap();
    assert_eq!(held.device, "s23");
    assert_eq!(held.key, key.public);
    assert_eq!(
        held.words,
        pairing_words(&profile, &server, &bytes, &key.public)
    );
    assert_eq!(held.expires_in_secs, 60);
    assert!(env.pump(&mut offer, now).is_empty());
    assert!(!env.has_key(&key.public));

    // While the code is held, a device's request is busy, and so is
    // another code.
    let busy = env.request(&mut offer, "t3", bytes, now);
    assert_eq!(busy.ack, Some(PairAck::Refused(PairRefusal::Busy)));
    assert_eq!(offer.hold_code(&code(&server), now), Err(HoldError::Busy));

    offer.accept(None, roles(&["harness"]), false, now).unwrap();
    // A code has no session to tell.
    assert!(env.pump(&mut offer, now).is_empty());
    assert!(env.has_key(&key.public));
    assert_eq!(offer.hold_code(&code(&server), now), Err(HoldError::Ended));
    // The device connects with IK afterwards.
    assert!(env.reconnect(&key, b""));
}

#[test]
fn a_code_after_the_expiry_is_refused() {
    let env = start();
    let t0 = Instant::now();
    let mut offer = env.offer(1, t0);
    let key = generate_keypair().unwrap();
    let code = DeviceCode {
        key: key.public,
        name: "s23".to_string(),
    }
    .encode(&profile(), &env.server.public_key())
    .unwrap();
    assert_eq!(
        offer.hold_code(&code, t0 + Duration::from_secs(1)),
        Err(HoldError::Ended)
    );
}

#[test]
fn a_name_in_use_is_refused_and_replace_swaps_it() {
    let mut env = start();
    let now = Instant::now();

    let mut offer = env.offer(60, now);
    let first = {
        let bytes = offer.offer();
        env.request(&mut offer, "s23", bytes, now)
    };
    env.pump(&mut offer, now);
    offer.accept(None, roles(&["harness"]), false, now).unwrap();

    // The same name again, without replace: refused, the device told so,
    // the run over, the file unchanged.
    let before = std::fs::read_to_string(env.auth_path()).unwrap();
    let mut offer = env.offer(60, now);
    let second = {
        let bytes = offer.offer();
        env.request(&mut offer, "s23", bytes, now)
    };
    env.pump(&mut offer, now);
    assert_eq!(
        offer.accept(None, roles(&["companion"]), false, now),
        Err(AnswerError::Add(AddError::NameInUse("s23".to_string())))
    );
    env.pump(&mut offer, now);
    assert_eq!(env.result_of(second.id), Some(PairResult::Refused));
    assert!(offer.is_finished());
    assert_eq!(std::fs::read_to_string(env.auth_path()).unwrap(), before);

    // With replace: the new key takes the name.
    let mut offer = env.offer(60, now);
    let third = {
        let bytes = offer.offer();
        env.request(&mut offer, "s23", bytes, now)
    };
    env.pump(&mut offer, now);
    let accepted = offer
        .accept(None, roles(&["companion"]), true, now)
        .unwrap();
    let replaced = accepted.replaced.unwrap();
    assert_eq!(replaced.public_key(), Some(first.key.public));
    env.pump(&mut offer, now);
    assert_eq!(env.result_of(third.id), Some(PairResult::Added));
    let file = env.auth();
    assert_eq!(file.clients.len(), 1);
    assert_eq!(file.clients[0].key, format_key(&third.key.public));
    assert!(!env.reconnect(&first.key, b""));
    assert!(env.reconnect(&third.key, b""));
}

#[test]
fn a_bad_name_is_refused_and_ends_the_run() {
    let mut env = start();
    let now = Instant::now();
    let mut offer = env.offer(60, now);
    let phone = {
        let bytes = offer.offer();
        env.request(&mut offer, "s23", bytes, now)
    };
    env.pump(&mut offer, now);
    let error = offer
        .accept(Some("no spaces"), roles(&["companion"]), false, now)
        .unwrap_err();
    assert_eq!(error, AnswerError::BadName("no spaces".to_string()));
    assert!(error.to_string().contains("1 to 64"), "{error}");
    env.pump(&mut offer, now);
    assert_eq!(env.result_of(phone.id), Some(PairResult::Refused));
    assert!(!env.auth_path().exists());
}

#[test]
fn revoking_a_key_removes_it_and_it_no_longer_connects() {
    let mut env = start();
    let now = Instant::now();
    let mut offer = env.offer(60, now);
    let phone = {
        let bytes = offer.offer();
        env.request(&mut offer, "s23", bytes, now)
    };
    env.pump(&mut offer, now);
    offer
        .accept(None, roles(&["companion"]), false, now)
        .unwrap();
    assert!(env.reconnect(&phone.key, b""));

    let removed = env.server.revoke(&phone.key.public).unwrap().unwrap();
    assert_eq!(removed.name, "s23");
    assert!(env.server.authorize(&phone.key.public).is_none());
    assert!(!env.reconnect(&phone.key, b""));
    assert_eq!(env.server.revoke(&phone.key.public), Ok(None));
    let text = std::fs::read_to_string(env.auth_path()).unwrap();
    assert_eq!(text, HEADER);
}

#[test]
fn an_unreadable_authorized_keys_file_authorizes_nobody() {
    use std::os::unix::fs::PermissionsExt;
    let mut env = start();
    let now = Instant::now();
    let mut offer = env.offer(60, now);
    let phone = {
        let bytes = offer.offer();
        env.request(&mut offer, "s23", bytes, now)
    };
    env.pump(&mut offer, now);
    offer
        .accept(None, roles(&["companion"]), false, now)
        .unwrap();
    std::fs::set_permissions(env.auth_path(), std::fs::Permissions::from_mode(0o622)).unwrap();
    assert!(env.server.authorize(&phone.key.public).is_none());
    assert!(!env.reconnect(&phone.key, b""));
}

// The offer's link and the builder.

#[test]
fn the_offer_link_carries_the_key_the_addresses_and_the_offer() {
    let env = start();
    let now = Instant::now();
    let offer = env.offer(60, now);
    let url = offer.url().unwrap();
    assert!(url.starts_with("hltest://"), "{url}");
    let expected = PairingPayload {
        server_key: env.server.public_key(),
        addresses: vec![ADDRESS.to_string()],
        offer: Some(offer.offer()),
    };
    assert_eq!(
        PairingPayload::from_url(&profile(), &url).unwrap(),
        expected
    );
    assert_eq!(
        PairingPayload::decode(&profile(), &offer.string().unwrap()).unwrap(),
        expected
    );
    assert_eq!(offer.payload(), &expected);
    assert_eq!(
        env.server
            .offer_addresses(&[], crate::VpnOffer::None, &crate::FakeMachine::default()),
        Ok(vec![ADDRESS.to_string()])
    );
}

#[test]
fn the_builder_needs_every_setting_and_keeps_the_key() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path();
    let missing = |b: crate::ServerBuilder| b.build().unwrap_err();
    assert_eq!(
        missing(
            Server::builder()
                .key_file(path.join("k"))
                .authorized_keys(path.join("a"))
                .auth_header(HEADER)
                .addresses(AddressPolicy::LoopbackOnly)
        ),
        ServerError::Missing("a profile")
    );
    assert_eq!(
        missing(
            Server::builder()
                .profile(profile())
                .authorized_keys(path.join("a"))
                .auth_header(HEADER)
                .addresses(AddressPolicy::LoopbackOnly)
        ),
        ServerError::Missing("a key file")
    );
    assert_eq!(
        missing(
            Server::builder()
                .profile(profile())
                .key_file(path.join("k"))
                .auth_header(HEADER)
                .addresses(AddressPolicy::LoopbackOnly)
        ),
        ServerError::Missing("an authorized-keys file")
    );
    assert_eq!(
        missing(
            Server::builder()
                .profile(profile())
                .key_file(path.join("k"))
                .authorized_keys(path.join("a"))
                .addresses(AddressPolicy::LoopbackOnly)
        ),
        ServerError::Missing("an authorized-keys header")
    );
    assert_eq!(
        missing(
            Server::builder()
                .profile(profile())
                .key_file(path.join("k"))
                .authorized_keys(path.join("a"))
                .auth_header(HEADER)
        ),
        ServerError::Missing("an address policy")
    );
    for bad in ["", "# no newline", "not a comment\n", "# one\nnot\n"] {
        assert_eq!(
            missing(builder(path).auth_header(bad)),
            ServerError::BadHeader,
            "{bad:?}"
        );
    }
    // Nothing was created by the refused builds.
    assert!(!path.join("state").exists());

    // The key file is made 0600 once, and the same key read after.
    let one = builder(path).build().unwrap();
    let mode = std::fs::metadata(path.join("state/link.key"))
        .unwrap()
        .permissions();
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(mode.mode() & 0o777, 0o600);
    let two = builder(path).build().unwrap();
    assert_eq!(one.public_key(), two.public_key());
    assert_eq!(one.static_key().public(), one.public_key());
    assert_eq!(one.profile(), &profile());
    assert_eq!(one.auth_header(), HEADER);

    // A key file others may read is refused.
    std::fs::set_permissions(
        path.join("state/link.key"),
        std::fs::Permissions::from_mode(0o644),
    )
    .unwrap();
    assert!(matches!(
        builder(path).build().unwrap_err(),
        ServerError::KeyFile(e) if e.contains("0600")
    ));
}

#[test]
fn the_builder_holds_a_vpn() {
    use libhardline_vpn::Vpn;
    use libhardline_vpn::fake::FakeVpn;
    let dir = tempfile::tempdir().unwrap();
    let server = builder(dir.path()).build().unwrap();
    assert!(server.vpn().is_none());
    let vpn = Vpn::builder()
        .service_prefix("test.example.vpn")
        .fake(std::sync::Arc::new(FakeVpn::stopped()))
        .build()
        .unwrap();
    let server = builder(dir.path()).vpn(vpn).build().unwrap();
    assert_eq!(server.vpn().unwrap().service_prefix(), "test.example.vpn");
}
