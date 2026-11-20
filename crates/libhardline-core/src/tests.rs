//! The link and the pairing request driven by hand, with no runtime and no
//! I/O: bytes move between two state machines in memory. These are
//! flankr's link tests (stream, handshake and pairing), ported from its
//! async duplex to the sans-IO machines, and the extraction plan's step 4
//! checks.

use std::io::ErrorKind;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
use std::time::Duration;

use curve25519_dalek::montgomery::MontgomeryPoint;
use libhardline_proto::{
    DEVICE_NAME_MAX, KEY_LEN, MAX_CHUNK, MAX_FIRST_MESSAGE, MAX_FRAME, MAX_MESSAGE, MODE_PAIR,
    MODE_RECONNECT, OFFER_LEN, PairAck, PairMessageError, PairRefusal, PairResult, PairingPayload,
    Profile, pairing_words, remote_id,
};

use super::*;
use crate::connection::Transport;
use crate::handshake::{framed, nk_initiator, nk_responder};

mod recv_fuzz;

fn hltest() -> Profile {
    Profile::builder().url_scheme("hltest").build().unwrap()
}

/// Everything a machine asked for, in order.
#[derive(Default, Debug)]
struct Drained {
    bytes: Vec<u8>,
    transmits: usize,
    events: Vec<Event>,
    dials: Vec<String>,
}

fn push(d: &mut Drained, out: Output) {
    match out {
        Output::Transmit(b) => {
            d.transmits += 1;
            d.bytes.extend_from_slice(&b);
        }
        Output::Event(e) => d.events.push(e),
        Output::Dial(a) => d.dials.push(a),
        Output::Timeout(_) => panic!("this version keeps no timers"),
    }
}

fn drain(c: &mut Connection) -> Drained {
    let mut d = Drained::default();
    while let Some(out) = c.poll_output() {
        push(&mut d, out);
    }
    d
}

fn drain_request(r: &mut PairRequest) -> Drained {
    let mut d = Drained::default();
    while let Some(out) = r.poll_output() {
        push(&mut d, out);
    }
    d
}

fn drain_session(s: &mut PairSession) -> (Vec<u8>, Vec<PairEvent>) {
    let (mut bytes, mut events) = (Vec::new(), Vec::new());
    while let Some(out) = s.poll_output() {
        match out {
            PairOutput::Transmit(b) => bytes.extend_from_slice(&b),
            PairOutput::Event(e) => events.push(e),
        }
    }
    (bytes, events)
}

/// The server side for the client's first bytes (its mode byte, then the
/// rest), as an adapter's accept would make it.
fn accept(profile: &Profile, server: &StaticKeypair, bytes: &[u8]) -> Incoming {
    let (&mode, rest) = bytes.split_first().expect("a mode byte");
    let mut incoming = Incoming::accept(profile, server.clone(), mode).unwrap();
    match &mut incoming {
        Incoming::Link(c) => c.handle_input(rest).unwrap(),
        Incoming::Pair(s) => s.handle_input(rest).unwrap(),
    }
    incoming
}

fn link(incoming: Incoming) -> Connection {
    match incoming {
        Incoming::Link(c) => c,
        Incoming::Pair(_) => panic!("a pairing request where a link was expected"),
    }
}

fn session(incoming: Incoming) -> PairSession {
    match incoming {
        Incoming::Pair(s) => s,
        Incoming::Link(_) => panic!("a link where a pairing request was expected"),
    }
}

/// Moves bytes both ways until neither side has any, answering the
/// server's `Authorize` with `allow`. Returns each side's events.
fn run(
    client: &mut Connection,
    server: &mut Connection,
    allow: impl Fn(&[u8; KEY_LEN]) -> bool,
) -> (Vec<Event>, Vec<Event>) {
    let (mut ce, mut se) = (Vec::new(), Vec::new());
    loop {
        let c = drain(client);
        let s = drain(server);
        ce.extend(c.events);
        let mut authorized = false;
        for e in s.events {
            if let Event::Authorize { peer } = &e {
                server.authorize(allow(peer)).unwrap();
                authorized = true;
            }
            se.push(e);
        }
        if !c.bytes.is_empty() && !server.is_closed() {
            server.handle_input(&c.bytes).unwrap();
        }
        if !s.bytes.is_empty() && !client.is_closed() {
            client.handle_input(&s.bytes).unwrap();
        }
        if c.bytes.is_empty() && s.bytes.is_empty() && !authorized {
            return (ce, se);
        }
    }
}

fn ready_first(events: &[Event]) -> Option<(&[u8; KEY_LEN], &[u8])> {
    events.iter().find_map(|e| match e {
        Event::Ready { peer, first } => Some((peer, first.as_slice())),
        _ => None,
    })
}

fn messages(events: Vec<Event>) -> Vec<(u16, Vec<u8>)> {
    events
        .into_iter()
        .filter_map(|e| match e {
            Event::Message { protocol, bytes } => Some((protocol, bytes)),
            _ => None,
        })
        .collect()
}

fn closed(events: &[Event]) -> Option<&CloseReason> {
    events.iter().find_map(|e| match e {
        Event::Closed(r) => Some(r),
        _ => None,
    })
}

/// An open link: (client, server), with `first` carried in the handshake.
fn connected_with(first: Option<&[u8]>) -> (Connection, Connection) {
    let p = hltest();
    let server = generate_keypair().unwrap();
    let client = generate_keypair().unwrap();
    let mut c = Connection::client(&p, client.clone(), &server.public, first).unwrap();
    let hello = drain(&mut c);
    assert_eq!(hello.bytes[0], MODE_RECONNECT);
    let mut s = link(accept(&p, &server, &hello.bytes));
    let (ce, se) = run(&mut c, &mut s, |key| key == &client.public);
    assert_eq!(ready_first(&ce), Some((&server.public, &[][..])));
    assert_eq!(ready_first(&se).unwrap().0, &client.public);
    assert!(c.is_open() && s.is_open());
    (c, s)
}

fn connected() -> (Connection, Connection) {
    connected_with(None)
}

/// Sends `message` on `protocol` from `a` and returns what `b` read.
fn carry(a: &mut Connection, b: &mut Connection, protocol: u16, message: &[u8]) -> Vec<Event> {
    a.send(protocol, message).unwrap();
    let d = drain(a);
    b.handle_input(&d.bytes).unwrap();
    drain(b).events
}

#[test]
fn reconnect_carries_the_first_message() {
    let p = hltest();
    let server = generate_keypair().unwrap();
    let client = generate_keypair().unwrap();
    let mut c = Connection::client(&p, client.clone(), &server.public, Some(b"hello")).unwrap();
    assert!(matches!(c.send(0, b"early"), Err(LinkError::NotReady)));
    let hello = drain(&mut c);
    let mut s = link(accept(&p, &server, &hello.bytes));
    let (ce, se) = run(&mut c, &mut s, |key| key == &client.public);
    assert_eq!(ready_first(&se), Some((&client.public, &b"hello"[..])));
    assert_eq!(ready_first(&ce), Some((&server.public, &[][..])));
    assert_eq!(s.peer(), Some(client.public));
    assert_eq!(c.peer(), Some(server.public));
    assert_eq!(
        messages(carry(&mut s, &mut c, 0, b"welcome")),
        [(0, b"welcome".to_vec())]
    );
    assert_eq!(messages(carry(&mut c, &mut s, 0, b"")), [(0, vec![])]);
}

#[test]
fn a_first_message_over_the_limit_is_refused() {
    let p = hltest();
    let server = generate_keypair().unwrap();
    let client = generate_keypair().unwrap();
    let big = vec![0u8; MAX_FIRST_MESSAGE + 1];
    assert!(matches!(
        Connection::client(&p, client, &server.public, Some(&big)),
        Err(LinkError::FirstMessageTooLarge)
    ));
    // The largest one fits in the first frame.
    let (_, s) = connected_with(Some(&big[..MAX_FIRST_MESSAGE]));
    assert!(s.is_open());
}

/// A [`StaticKey`] that keeps its key pair to itself, as a key store does,
/// and counts its Diffie-Hellmans; with `fail`, it is a locked store.
#[derive(Clone)]
struct StoreKey {
    pair: StaticKeypair,
    dhs: Arc<AtomicUsize>,
    fail: bool,
}

impl StaticKey for StoreKey {
    fn public(&self) -> [u8; KEY_LEN] {
        self.pair.public
    }

    fn dh(&self, peer: &[u8; KEY_LEN]) -> Option<[u8; KEY_LEN]> {
        self.dhs.fetch_add(1, SeqCst);
        if self.fail {
            return None;
        }
        NoiseKey::dh(&self.pair, peer)
    }
}

fn store_key(fail: bool) -> StoreKey {
    StoreKey {
        pair: generate_keypair().unwrap(),
        dhs: Default::default(),
        fail,
    }
}

#[test]
fn a_key_store_key_connects() {
    let p = hltest();
    let server = generate_keypair().unwrap();
    let client = store_key(false);
    let mut c = Connection::client(&p, client.clone(), &server.public, Some(b"hello")).unwrap();
    let hello = drain(&mut c);
    let mut s = link(accept(&p, &server, &hello.bytes));
    let (ce, _) = run(&mut c, &mut s, |key| key == &client.pair.public);
    assert!(ready_first(&ce).is_some());
    // IK: `ss` on the first message and `se` on the reply.
    assert_eq!(client.dhs.load(SeqCst), 2);
    assert_eq!(
        messages(carry(&mut s, &mut c, 0, b"welcome")),
        [(0, b"welcome".to_vec())]
    );
}

#[test]
fn a_locked_key_store_fails_the_handshake() {
    let p = hltest();
    let server = generate_keypair().unwrap();
    let mut c = Connection::client(&p, store_key(true), &server.public, Some(b"hello")).unwrap();
    let d = drain(&mut c);
    assert!(d.bytes.is_empty(), "nothing is sent");
    assert!(
        matches!(
            closed(&d.events),
            Some(CloseReason::Error(LinkError::Noise(_)))
        ),
        "{:?}",
        d.events
    );
    // With an address plan it does not try the other addresses.
    let plan = addrs(&["a", "b"]);
    let mut c = Connection::dial(&p, store_key(true), &server.public, &plan, None).unwrap();
    assert_eq!(drain(&mut c).dials, [plan[0].clone()]);
    c.handle_dialed(&plan[0], Ok(()));
    let d = drain(&mut c);
    assert!(d.dials.is_empty());
    assert!(matches!(
        closed(&d.events),
        Some(CloseReason::Error(LinkError::Noise(_)))
    ));
}

#[test]
fn ik_with_a_rejected_key_gets_no_reply() {
    let p = hltest();
    let server = generate_keypair().unwrap();
    let client = generate_keypair().unwrap();
    let mut c = Connection::client(&p, client, &server.public, Some(b"hello")).unwrap();
    let hello = drain(&mut c);
    let mut s = link(accept(&p, &server, &hello.bytes));
    let (_, se) = run(&mut c, &mut s, |_| false);
    assert!(matches!(
        closed(&se),
        Some(CloseReason::Error(LinkError::Unauthorized))
    ));
    // Not a single byte came back; the server's owner closes the
    // transport, which the client reads as its end.
    assert!(!c.is_open() && !c.is_closed());
    c.handle_eof();
    assert!(matches!(
        closed(&drain(&mut c).events),
        Some(CloseReason::PeerClosed)
    ));
    assert!(matches!(c.handle_input(b"x"), Err(LinkError::Closed)));
}

#[test]
fn an_unknown_mode_byte_closes_the_connection() {
    // 0x01 was a pairing handshake that was removed, and is unknown.
    let server = generate_keypair().unwrap();
    for mode in [0x00, 0x01, 0x04, 0xFF] {
        assert!(matches!(
            Incoming::accept(&hltest(), server.clone(), mode),
            Err(LinkError::UnknownMode(m)) if m == mode
        ));
        assert!(matches!(Mode::from_byte(mode), Err(LinkError::UnknownMode(m)) if m == mode));
    }
    assert_eq!(Mode::from_byte(MODE_RECONNECT).unwrap(), Mode::Reconnect);
    assert_eq!(Mode::from_byte(MODE_PAIR).unwrap(), Mode::Pair);
    assert_eq!(Mode::Pair.byte(), 0x03);
    assert_eq!(Mode::Reconnect.byte(), 0x02);
}

#[test]
fn input_split_anywhere_reads_the_same() {
    // The handshake and the messages, one byte at a time.
    let p = hltest();
    let server = generate_keypair().unwrap();
    let client = generate_keypair().unwrap();
    let mut c = Connection::client(&p, client.clone(), &server.public, Some(b"hi")).unwrap();
    let hello = drain(&mut c).bytes;
    let mut s = link(accept(&p, &server, &hello[..1]));
    for b in &hello[1..] {
        s.handle_input(std::slice::from_ref(b)).unwrap();
    }
    let se = drain(&mut s).events;
    assert!(matches!(se[..], [Event::Authorize { .. }]));
    s.authorize(true).unwrap();
    let reply = drain(&mut s);
    assert_eq!(
        ready_first(&reply.events),
        Some((&client.public, &b"hi"[..]))
    );
    for b in &reply.bytes {
        c.handle_input(std::slice::from_ref(b)).unwrap();
    }
    assert!(ready_first(&drain(&mut c).events).is_some());
    let big: Vec<u8> = (0..2 * MAX_CHUNK + 5).map(|i| (i % 249) as u8).collect();
    c.send(2, &big).unwrap();
    c.send(0, b"after").unwrap();
    let bytes = drain(&mut c).bytes;
    let mut got = Vec::new();
    for piece in bytes.chunks(1000) {
        s.handle_input(piece).unwrap();
        got.extend(messages(drain(&mut s).events));
    }
    assert_eq!(got, [(2, big), (0, b"after".to_vec())]);
}

#[test]
fn one_mib_round_trips_in_chunks() {
    let (mut a, mut b) = connected();
    let msg: Vec<u8> = (0..MAX_MESSAGE).map(|i| (i % 251) as u8).collect();
    assert!(msg.len() > 16 * MAX_CHUNK, "the message spans many frames");
    a.send(0, &msg).unwrap();
    let sent = drain(&mut a);
    assert_eq!(sent.transmits, 1);
    let frames = MAX_MESSAGE.div_ceil(MAX_CHUNK);
    assert_eq!(sent.bytes.len(), MAX_MESSAGE + frames * (2 + 16 + 1));
    b.handle_input(&sent.bytes).unwrap();
    assert_eq!(messages(drain(&mut b).events), [(0, msg)]);

    // A message of exactly one chunk fills one frame, and the link stays
    // in step.
    let one = vec![7u8; MAX_CHUNK];
    a.send(0, &one).unwrap();
    assert_eq!(drain(&mut a).bytes.len(), 2 + MAX_FRAME);
    assert_eq!(messages(carry(&mut b, &mut a, 0, &one)), [(0, one)]);
}

#[test]
fn one_mib_plus_one_byte_closes_the_connection() {
    let (mut a, mut b) = connected();
    let msg = vec![1u8; MAX_MESSAGE + 1];

    // The sender refuses it outright and stays open.
    assert!(matches!(a.send(0, &msg), Err(LinkError::MessageTooLarge)));
    assert!(a.is_open());
    assert!(drain(&mut a).bytes.is_empty());

    // A sender that does not check is cut off by the receiver.
    a.send_unchecked(0, &msg).unwrap();
    let bytes = drain(&mut a).bytes;
    b.handle_input(&bytes).unwrap();
    let events = drain(&mut b).events;
    assert!(matches!(
        events[..],
        [Event::Closed(CloseReason::Error(
            LinkError::MessageTooLarge
        ))]
    ));
    assert!(matches!(b.handle_input(&bytes), Err(LinkError::Closed)));
    assert!(matches!(b.send(0, b"x"), Err(LinkError::Closed)));
}

#[test]
fn every_protocol_0_to_14_round_trips_in_its_nibble() {
    let (mut a, mut b) = connected();
    for protocol in 0u16..=14 {
        let got = carry(&mut a, &mut b, protocol, format!("p{protocol}").as_bytes());
        assert_eq!(
            messages(got),
            [(protocol, format!("p{protocol}").into_bytes())]
        );
    }
    // The raw flag bytes a sender writes: protocol high, *more* in bit 0.
    a.send_raw_frames(&[(0x01, b"ab"), (0x00, b"c")]);
    a.send_raw_frames(&[(0x11, b"ab"), (0x10, b"c")]);
    a.send_raw_frames(&[(0x21, b"ab"), (0x20, b"c")]);
    a.send_raw_frames(&[(0xE0, b"e")]);
    let bytes = drain(&mut a).bytes;
    b.handle_input(&bytes).unwrap();
    assert_eq!(
        messages(drain(&mut b).events),
        [
            (0, b"abc".to_vec()),
            (1, b"abc".to_vec()),
            (2, b"abc".to_vec()),
            (14, b"e".to_vec())
        ]
    );
}

#[test]
fn send_refuses_protocol_15_and_up() {
    let (mut a, _) = connected();
    for protocol in [15u16, 16, 255, 256, u16::MAX] {
        assert!(matches!(
            a.send(protocol, b"x"),
            Err(LinkError::Protocol(p)) if p == protocol
        ));
    }
    assert!(a.is_open());
    assert!(drain(&mut a).bytes.is_empty());
}

/// Sends `frames` raw and expects the receiver to close with `BadFrame`.
fn expect_bad_frame(frames: &[(u8, &[u8])]) {
    let (mut a, mut b) = connected();
    a.send_raw_frames(frames);
    let bytes = drain(&mut a).bytes;
    b.handle_input(&bytes).unwrap();
    let events = drain(&mut b).events;
    assert!(
        matches!(
            events[..],
            [Event::Closed(CloseReason::Error(LinkError::BadFrame))]
        ),
        "{frames:?}: {events:?}"
    );
    assert!(b.is_closed());
}

#[test]
fn a_received_protocol_15_closes_with_bad_frame() {
    expect_bad_frame(&[(0xF0, b"x")]);
    expect_bad_frame(&[(0xF1, b"x")]);
    expect_bad_frame(&[(0x01, b"a"), (0xF0, b"b")]);
}

#[test]
fn reserved_flag_bits_are_bad_frame() {
    for flag in [0x02, 0x04, 0x08, 0x0E, 0x03, 0x12, 0x18] {
        expect_bad_frame(&[(flag, b"x")]);
    }
    // On a later frame of a message, too.
    expect_bad_frame(&[(0x01, b"a"), (0x04, b"b")]);
    expect_bad_frame(&[(0x11, b"a"), (0x12, b"b")]);
}

#[test]
fn a_protocol_changing_mid_message_is_bad_frame() {
    expect_bad_frame(&[(0x01, b"a"), (0x10, b"b")]);
    expect_bad_frame(&[(0x11, b"a"), (0x00, b"b")]);
    expect_bad_frame(&[(0x11, b"a"), (0x01, b"b"), (0x00, b"c")]);
    expect_bad_frame(&[(0x21, b"a"), (0x00, b"b")]);
    expect_bad_frame(&[(0x01, b"a"), (0x20, b"b")]);
}

#[test]
fn a_frame_that_does_not_decrypt_closes_with_noise() {
    let (mut a, mut b) = connected();
    a.send(0, b"x").unwrap();
    let mut bytes = drain(&mut a).bytes;
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    b.handle_input(&bytes).unwrap();
    assert!(matches!(
        drain(&mut b).events[..],
        [Event::Closed(CloseReason::Error(LinkError::Noise(_)))]
    ));
}

#[test]
fn large_messages_of_several_protocols_interleave_whole() {
    let (mut a, mut b) = connected();
    let big: Vec<u8> = (0..3 * MAX_CHUNK + 17).map(|i| (i % 253) as u8).collect();
    assert!(big.len() > 65 * 1024);
    a.send(1, &big).unwrap();
    a.send(2, b"b").unwrap();
    a.send(0, &big[..MAX_CHUNK + 1]).unwrap();
    a.send(1, b"").unwrap();
    let bytes = drain(&mut a).bytes;
    b.handle_input(&bytes).unwrap();
    assert_eq!(
        messages(drain(&mut b).events),
        [
            (1, big.clone()),
            (2, b"b".to_vec()),
            (0, big[..MAX_CHUNK + 1].to_vec()),
            (1, vec![])
        ]
    );
}

#[test]
fn close_reports_once_and_stops_the_link() {
    let (mut a, _) = connected();
    a.send(0, b"queued").unwrap();
    a.close(CloseReason::Local);
    a.close(CloseReason::PeerClosed);
    let d = drain(&mut a);
    assert_eq!(d.transmits, 1, "output queued before the close stays");
    assert!(matches!(d.events[..], [Event::Closed(CloseReason::Local)]));
    assert!(matches!(a.send(0, b"x"), Err(LinkError::Closed)));
    assert!(matches!(a.authorize(true), Err(LinkError::Closed)));
    a.handle_timeout(std::time::Instant::now());
    assert!(a.poll_output().is_none());
}

#[test]
fn the_server_side_ends_when_the_client_does() {
    let (_, mut s) = connected();
    s.handle_eof();
    assert!(matches!(
        drain(&mut s).events[..],
        [Event::Closed(CloseReason::PeerClosed)]
    ));
}

#[test]
fn authorize_is_only_for_a_waiting_server() {
    let p = hltest();
    let server = generate_keypair().unwrap();
    let mut s = Connection::server(&p, server).unwrap();
    assert!(matches!(s.authorize(true), Err(LinkError::NotReady)));
    let (mut c, _) = connected();
    assert!(matches!(c.authorize(true), Err(LinkError::NotReady)));
}

#[test]
fn different_profiles_do_not_handshake() {
    let server = generate_keypair().unwrap();
    let client = generate_keypair().unwrap();
    let flankr = Profile::builder().url_scheme("flankr").build().unwrap();
    let mut c = Connection::client(&hltest(), client, &server.public, None).unwrap();
    let hello = drain(&mut c);
    let mut s = link(accept(&flankr, &server, &hello.bytes));
    assert!(matches!(
        drain(&mut s).events[..],
        [Event::Closed(CloseReason::Error(LinkError::Noise(_)))]
    ));
}

// The address plan.

fn addrs(names: &[&str]) -> Vec<String> {
    names
        .iter()
        .map(|n| format!("{n}.example.test:7347"))
        .collect()
}

#[test]
fn a_dial_plan_moves_past_failed_addresses() {
    let p = hltest();
    let server = generate_keypair().unwrap();
    let client = generate_keypair().unwrap();
    let plan = addrs(&["a", "b", "c", "d"]);
    let mut c = Connection::dial(&p, client, &server.public, &plan, Some(b"hi")).unwrap();
    assert_eq!(drain(&mut c).dials, [plan[0].clone()]);

    // a: the dial fails.
    c.handle_input(b"ignored before the dial").unwrap();
    c.handle_dialed(&plan[1], Ok(()));
    assert!(
        drain(&mut c).bytes.is_empty(),
        "a report for another address"
    );
    c.handle_dialed(&plan[0], Err(ErrorKind::ConnectionRefused));
    assert_eq!(drain(&mut c).dials, [plan[1].clone()]);

    // b: connects, and the server closes with no reply.
    c.handle_dialed(&plan[1], Ok(()));
    let first = drain(&mut c).bytes;
    assert_eq!(first[0], MODE_RECONNECT);
    c.handle_eof();
    assert_eq!(drain(&mut c).dials, [plan[2].clone()]);

    // c: connects, and the owner's timer runs out during the handshake.
    c.handle_dialed(&plan[2], Ok(()));
    assert!(!drain(&mut c).bytes.is_empty());
    c.handle_dialed(&plan[2], Err(ErrorKind::TimedOut));
    assert_eq!(drain(&mut c).dials, [plan[3].clone()]);

    // d: the handshake finishes, with a fresh first message.
    c.handle_dialed(&plan[3], Ok(()));
    let hello = drain(&mut c);
    let mut s = link(accept(&p, &server, &hello.bytes));
    let (ce, se) = run(&mut c, &mut s, |_| true);
    assert!(ready_first(&ce).is_some());
    assert_eq!(ready_first(&se).unwrap().1, b"hi");
    // A late report changes nothing once open.
    c.handle_dialed(&plan[3], Err(ErrorKind::TimedOut));
    assert!(c.is_open());
}

#[test]
fn a_dial_plan_with_no_address_left_is_unreachable() {
    let p = hltest();
    let server = generate_keypair().unwrap();
    let client = generate_keypair().unwrap();
    let mut c = Connection::dial(&p, client.clone(), &server.public, &[], None).unwrap();
    assert!(matches!(
        drain(&mut c).events[..],
        [Event::Closed(CloseReason::Unreachable { last: None })]
    ));

    let plan = addrs(&["a", "b"]);
    let mut c = Connection::dial(&p, client, &server.public, &plan, None).unwrap();
    drain(&mut c);
    c.handle_dialed(&plan[0], Err(ErrorKind::ConnectionRefused));
    drain(&mut c);
    // b answers with a frame that does not decrypt.
    c.handle_dialed(&plan[1], Ok(()));
    drain(&mut c);
    c.handle_input(&[0, 3, 1, 2, 3]).unwrap();
    let d = drain(&mut c);
    match &d.events[..] {
        [Event::Closed(CloseReason::Unreachable { last: Some(last) })] => {
            assert!(matches!(**last, CloseReason::Error(LinkError::Noise(_))))
        }
        other => panic!("{other:?}"),
    }
}

// A handshake through a vault whose key type libhardline does not know.

/// X25519 done here on a plain array: a key type foreign to libhardline.
struct ForeignKey([u8; 32]);

impl NoiseKey for ForeignKey {
    fn public(&self) -> [u8; 32] {
        MontgomeryPoint::mul_base_clamped(self.0).to_bytes()
    }

    fn dh(&self, peer: &[u8; 32]) -> Option<[u8; 32]> {
        let shared = MontgomeryPoint(*peer).mul_clamped(self.0).to_bytes();
        (shared != [0u8; 32]).then_some(shared)
    }
}

/// A vault of foreign keys that counts its loans and can be locked.
struct ForeignVault {
    key: ForeignKey,
    loans: AtomicUsize,
    locked: AtomicBool,
}

impl KeyVault for ForeignVault {
    fn generate(&self, _: &str) -> Result<[u8; 32], VaultError> {
        Err(VaultError::Platform("fixed key".into()))
    }

    fn public(&self, name: &str) -> Result<[u8; 32], VaultError> {
        check_name(name)?;
        Ok(NoiseKey::public(&self.key))
    }

    fn with_secret(&self, name: &str, f: &mut dyn FnMut(&dyn NoiseKey)) -> Result<(), VaultError> {
        check_name(name)?;
        if self.locked.load(SeqCst) {
            return Err(VaultError::DeviceLocked);
        }
        self.loans.fetch_add(1, SeqCst);
        f(&self.key);
        Ok(())
    }

    fn delete(&self, _: &str) -> Result<bool, VaultError> {
        Ok(false)
    }
}

#[test]
fn a_handshake_runs_through_a_foreign_vault() {
    let p = hltest();
    let vault = Arc::new(ForeignVault {
        key: ForeignKey([42u8; 32]),
        loans: AtomicUsize::new(0),
        locked: AtomicBool::new(false),
    });
    let key = VaultStaticKey::new(vault.clone(), "noise.static.0123456789abcdef").unwrap();
    assert_eq!(key.name(), "noise.static.0123456789abcdef");
    let device_public = StaticKey::public(&key);
    // The server's key is a NoiseSecret, used as a StaticKey directly.
    let server = NoiseSecret::generate().unwrap();
    let server_public = NoiseKey::public(&server);

    let mut c = Connection::client(&p, key.clone(), &server_public, Some(b"hello")).unwrap();
    let hello = drain(&mut c);
    let mut s = link(Incoming::accept(&p, server, hello.bytes[0]).unwrap());
    s.handle_input(&hello.bytes[1..]).unwrap();
    let (ce, se) = run(&mut c, &mut s, |peer| peer == &device_public);
    assert!(ready_first(&ce).is_some());
    assert_eq!(ready_first(&se), Some((&device_public, &b"hello"[..])));
    assert_eq!(vault.loans.load(SeqCst), 2, "one loan per Diffie-Hellman");
    assert_eq!(
        messages(carry(&mut s, &mut c, 3, b"ok")),
        [(3, b"ok".to_vec())]
    );

    // A locked vault fails the handshake, as a locked key store does.
    vault.locked.store(true, SeqCst);
    let server = generate_keypair().unwrap();
    let mut c = Connection::client(&p, key, &server.public, None).unwrap();
    assert!(matches!(
        closed(&drain(&mut c).events),
        Some(CloseReason::Error(LinkError::Noise(_)))
    ));
}

#[test]
fn public_key_matches_the_generated_pair() {
    let kp = generate_keypair().unwrap();
    assert_eq!(public_key(&kp.private).unwrap(), kp.public);
    assert_eq!(StaticKeypair::from_private(kp.private).unwrap(), kp);
    assert!(!format!("{kp:?}").contains(&format!("{:?}", kp.private)));
    // A StaticKeypair and a NoiseSecret of the same bytes agree.
    let secret = NoiseSecret::from_slice(&kp.private).unwrap();
    let peer = generate_keypair().unwrap();
    assert_eq!(StaticKey::public(&secret), kp.public);
    assert_eq!(
        StaticKey::dh(&secret, &peer.public),
        StaticKey::dh(&kp, &peer.public)
    );
}

// The pairing request over NK.

const DEVICE: &str = "pixel-9";

/// A request over an open transport, and the server's session for it.
fn pair_open(
    p: &Profile,
    server: &StaticKeypair,
    offer: [u8; OFFER_LEN],
    device_key: [u8; KEY_LEN],
) -> (PairRequest, PairSession) {
    let mut r = PairRequest::new(p, &server.public, &offer, &device_key, DEVICE).unwrap();
    let hello = drain_request(&mut r);
    assert_eq!(hello.bytes[0], MODE_PAIR);
    (r, session(accept(p, server, &hello.bytes)))
}

/// The server's bytes to the device: the server's events and the
/// device's.
fn to_device(s: &mut PairSession, r: &mut PairRequest) -> (Vec<PairEvent>, Vec<Event>) {
    let (bytes, se) = drain_session(s);
    if !bytes.is_empty() {
        r.handle_input(&bytes).unwrap();
    }
    (se, drain_request(r).events)
}

#[test]
fn a_pairing_request_round_trips_over_nk() {
    let p = hltest();
    let server = generate_keypair().unwrap();
    let offer = generate_offer().unwrap();
    let device = generate_keypair().unwrap().public;
    let (mut r, mut s) = pair_open(&p, &server, offer, device);
    assert_eq!(r.server_key(), server.public);
    assert_eq!(r.device_key(), device);

    let (_, events) = drain_session(&mut s);
    let words = match &events[..] {
        [
            PairEvent::Request {
                words,
                device: name,
                key,
                offer: got,
            },
        ] => {
            assert_eq!(name, DEVICE);
            assert_eq!(key, &device);
            assert_eq!(got, &offer);
            *words
        }
        other => panic!("{other:?}"),
    };
    // Both sides show the same words, from what each holds.
    assert_eq!(words, r.words());
    assert_eq!(words, pairing_words(&p, &server.public, &offer, &device));
    assert!(matches!(
        s.result(PairResult::Added),
        Err(LinkError::NotReady)
    ));

    s.ack(PairAck::Accepted {
        expires_in_secs: 42,
    })
    .unwrap();
    let (se, re) = to_device(&mut s, &mut r);
    assert!(se.is_empty());
    assert!(matches!(
        re[..],
        [Event::PairAck(PairAck::Accepted {
            expires_in_secs: 42
        })]
    ));
    assert!(!r.is_closed());

    s.result(PairResult::Added).unwrap();
    let (se, re) = to_device(&mut s, &mut r);
    assert!(matches!(se[..], [PairEvent::Ended(CloseReason::Done)]));
    assert!(matches!(
        re[..],
        [
            Event::Paired {
                result: PairResult::Added
            },
            Event::Closed(CloseReason::Done)
        ]
    ));
    assert!(r.is_closed() && s.is_closed());
}

#[test]
fn a_refused_pairing_request_carries_its_reason() {
    let p = hltest();
    let server = generate_keypair().unwrap();
    for reason in [
        PairRefusal::WrongOffer,
        PairRefusal::Expired,
        PairRefusal::Busy,
        PairRefusal::Malformed,
    ] {
        let (mut r, mut s) = pair_open(&p, &server, [5; OFFER_LEN], [6; KEY_LEN]);
        drain_session(&mut s);
        s.ack(PairAck::Refused(reason)).unwrap();
        let (se, re) = to_device(&mut s, &mut r);
        assert!(matches!(se[..], [PairEvent::Ended(CloseReason::Done)]));
        match &re[..] {
            [
                Event::PairAck(PairAck::Refused(got)),
                Event::Closed(CloseReason::Done),
            ] => assert_eq!(*got, reason),
            other => panic!("{other:?}"),
        }
    }
}

#[test]
fn every_pair_result_reaches_the_device() {
    let p = hltest();
    let server = generate_keypair().unwrap();
    for result in [PairResult::Added, PairResult::Refused, PairResult::Expired] {
        let (mut r, mut s) = pair_open(&p, &server, [1; OFFER_LEN], [2; KEY_LEN]);
        drain_session(&mut s);
        s.ack(PairAck::Accepted { expires_in_secs: 1 }).unwrap();
        s.result(result).unwrap();
        let (_, re) = to_device(&mut s, &mut r);
        assert!(matches!(&re[1], Event::Paired { result: got } if *got == result));
    }
}

#[test]
fn a_pairing_request_to_the_wrong_server_key_fails() {
    let p = hltest();
    let server = generate_keypair().unwrap();
    let other = generate_keypair().unwrap();
    let mut r =
        PairRequest::new(&p, &other.public, &[1; OFFER_LEN], &[2; KEY_LEN], DEVICE).unwrap();
    let hello = drain_request(&mut r);
    let mut s = session(accept(&p, &server, &hello.bytes));
    // The server cannot decrypt the request, and drops the connection.
    assert!(matches!(
        drain_session(&mut s).1[..],
        [PairEvent::Ended(CloseReason::Error(LinkError::Noise(_)))]
    ));
    r.handle_eof();
    assert!(matches!(
        drain_request(&mut r).events[..],
        [Event::Closed(CloseReason::PeerClosed)]
    ));
}

#[test]
fn a_server_with_no_offer_drops_the_request_unanswered() {
    let p = hltest();
    let server = generate_keypair().unwrap();
    let (mut r, s) = pair_open(&p, &server, [1; OFFER_LEN], [2; KEY_LEN]);
    drop(s);
    r.handle_eof();
    assert!(matches!(
        drain_request(&mut r).events[..],
        [Event::Closed(CloseReason::PeerClosed)]
    ));
}

#[test]
fn the_device_closing_is_seen_by_the_server() {
    let p = hltest();
    let server = generate_keypair().unwrap();
    let (mut r, mut s) = pair_open(&p, &server, [1; OFFER_LEN], [2; KEY_LEN]);
    drain_session(&mut s);
    s.ack(PairAck::Accepted {
        expires_in_secs: 60,
    })
    .unwrap();
    to_device(&mut s, &mut r);
    // Cancel on the device: it closes, and the server reads the end.
    r.close(CloseReason::Local);
    assert!(matches!(
        drain_request(&mut r).events[..],
        [Event::Closed(CloseReason::Local)]
    ));
    s.handle_eof();
    assert!(matches!(
        drain_session(&mut s).1[..],
        [PairEvent::Ended(CloseReason::PeerClosed)]
    ));
    assert!(matches!(
        s.result(PairResult::Added),
        Err(LinkError::Closed)
    ));
}

/// The device's first message by hand: a raw NK initiator for `request`.
fn raw_request(
    p: &Profile,
    server: &[u8; KEY_LEN],
    request: &[u8],
) -> (snow::HandshakeState, Vec<u8>) {
    let mut hs = nk_initiator(p, server).unwrap();
    let mut buf = vec![0u8; MAX_FRAME];
    let n = hs.write_message(request, &mut buf).unwrap();
    let hello = [&[MODE_PAIR][..], &framed(&buf[..n]).unwrap()].concat();
    (hs, hello)
}

fn request_bytes(name: &str) -> Vec<u8> {
    libhardline_proto::PairRequest {
        device_key: [2; KEY_LEN],
        name: name.into(),
        offer: [1; OFFER_LEN],
    }
    .to_bytes()
    .unwrap()
}

#[test]
fn a_held_session_ends_when_the_device_sends_anything() {
    let p = hltest();
    let server = generate_keypair().unwrap();
    let (mut hs, hello) = raw_request(&p, &server.public, &request_bytes(DEVICE));
    let mut s = session(accept(&p, &server, &hello));
    drain_session(&mut s);
    s.ack(PairAck::Accepted { expires_in_secs: 9 }).unwrap();
    let (ack, _) = drain_session(&mut s);
    let mut buf = vec![0u8; MAX_FRAME];
    hs.read_message(&ack[2..], &mut buf).unwrap();
    let mut device = Transport::new(hs).unwrap();
    s.handle_input(&device.seal(0, b"hello?").unwrap()).unwrap();
    assert!(matches!(
        drain_session(&mut s).1[..],
        [PairEvent::Ended(CloseReason::Error(LinkError::BadFrame))]
    ));
}

#[test]
fn a_result_on_another_protocol_or_malformed_closes_the_request() {
    let p = hltest();
    let server = generate_keypair().unwrap();
    for (protocol, bytes) in [(1u8, vec![1u8, 0]), (0, vec![1, 9]), (0, vec![2, 0])] {
        let mut r =
            PairRequest::new(&p, &server.public, &[1; OFFER_LEN], &[2; KEY_LEN], DEVICE).unwrap();
        let hello = drain_request(&mut r).bytes;
        // The server side by hand, to send what PairSession never would.
        let mut hs = nk_responder(&p, Arc::new(server.clone())).unwrap();
        let mut buf = vec![0u8; MAX_FRAME];
        hs.read_message(&hello[3..], &mut buf).unwrap();
        let n = hs
            .write_message(
                &PairAck::Accepted { expires_in_secs: 5 }.to_bytes(),
                &mut buf,
            )
            .unwrap();
        let mut reply = framed(&buf[..n]).unwrap();
        let mut t = Transport::new(hs).unwrap();
        reply.extend(t.seal(protocol, &bytes).unwrap());
        r.handle_input(&reply).unwrap();
        let events = drain_request(&mut r).events;
        assert!(matches!(events[0], Event::PairAck(_)));
        assert!(
            matches!(
                events[1],
                Event::Closed(CloseReason::Error(
                    LinkError::BadFrame | LinkError::Pairing(_)
                ))
            ),
            "{events:?}"
        );
    }
}

#[test]
fn a_malformed_request_is_reported_and_can_only_be_refused() {
    let p = hltest();
    let server = generate_keypair().unwrap();
    // A request whose name has a bad character.
    let mut bytes = request_bytes("ok");
    bytes[1 + KEY_LEN + 1] = b'/';
    let (mut hs, hello) = raw_request(&p, &server.public, &bytes);
    let mut s = session(accept(&p, &server, &hello));
    assert!(matches!(
        drain_session(&mut s).1[..],
        [PairEvent::Malformed(PairMessageError::BadName)]
    ));
    assert!(matches!(
        s.ack(PairAck::Accepted { expires_in_secs: 1 }),
        Err(LinkError::Pairing(PairMessageError::Malformed))
    ));
    s.ack(PairAck::Refused(PairRefusal::Malformed)).unwrap();
    let (reply, events) = drain_session(&mut s);
    assert!(matches!(events[..], [PairEvent::Ended(CloseReason::Done)]));
    let mut buf = vec![0u8; MAX_FRAME];
    let n = hs.read_message(&reply[2..], &mut buf).unwrap();
    assert_eq!(
        PairAck::from_bytes(&buf[..n]).unwrap(),
        PairAck::Refused(PairRefusal::Malformed)
    );
}

#[test]
fn a_bad_device_name_or_no_offer_cannot_pair() {
    let p = hltest();
    let server = generate_keypair().unwrap();
    for name in ["", "a/b", &"x".repeat(DEVICE_NAME_MAX + 1)] {
        assert!(matches!(
            PairRequest::new(&p, &server.public, &[1; OFFER_LEN], &[2; KEY_LEN], name),
            Err(LinkError::Pairing(PairMessageError::BadName))
        ));
    }
    let payload = PairingPayload {
        server_key: server.public,
        addresses: addrs(&["a"]),
        offer: None,
    };
    assert!(matches!(
        PairRequest::dial(&p, &payload, &[2; KEY_LEN], DEVICE),
        Err(LinkError::CannotPair)
    ));
}

#[test]
fn incoming_takes_both_modes() {
    let p = hltest();
    let server = generate_keypair().unwrap();
    let client = generate_keypair().unwrap();
    let mut c = Connection::client(&p, client, &server.public, None).unwrap();
    assert!(matches!(
        accept(&p, &server, &drain(&mut c).bytes),
        Incoming::Link(_)
    ));
    let (_, mut s) = pair_open(&p, &server, [3; OFFER_LEN], [4; KEY_LEN]);
    assert!(matches!(
        drain_session(&mut s).1[..],
        [PairEvent::Request { .. }]
    ));
}

#[test]
fn offers_are_random() {
    assert_ne!(generate_offer().unwrap(), generate_offer().unwrap());
    assert_eq!(PAIR_TIMEOUT_DEFAULT_SECS, 60);
    assert_eq!(PAIR_TIMEOUT_MAX_SECS, 300);
}

// The client: pair, then reconnect with the paired key, two cores in
// memory with time driven by hand.

#[test]
fn the_client_builder_needs_a_profile_vault_and_blobs() {
    let vault = Arc::new(MemoryVault::new());
    assert_eq!(
        Client::builder().build().err(),
        Some(ClientError::NoProfile)
    );
    assert_eq!(
        Client::builder().profile(hltest()).build().err(),
        Some(ClientError::NoVault)
    );
    assert_eq!(
        Client::builder()
            .profile(hltest())
            .vault(vault.clone())
            .build()
            .err(),
        Some(ClientError::NoBlobs)
    );
    assert_eq!(
        Client::builder()
            .profile(hltest())
            .vault(vault.clone())
            .blobs(vault.clone())
            .device_name("a b")
            .build()
            .err(),
        Some(ClientError::BadDeviceName)
    );
    let client = Client::builder()
        .profile(hltest())
        .vault(vault.clone())
        .blobs(vault)
        .build()
        .unwrap();
    assert_eq!(client.connect_timeout(), CONNECT_TIMEOUT_DEFAULT);
    assert_eq!(client.device_name(), None);
    let payload = PairingPayload {
        server_key: [1; KEY_LEN],
        addresses: addrs(&["a"]),
        offer: Some([1; OFFER_LEN]),
    };
    assert!(matches!(
        client.pair(&payload, &[2; KEY_LEN]),
        Err(LinkError::CannotPair)
    ));
}

#[test]
fn a_client_pairs_and_reconnects_with_no_runtime() {
    let p = hltest();
    let vault = Arc::new(MemoryVault::new());
    let client = Client::builder()
        .profile(p.clone())
        .vault(vault.clone())
        .blobs(vault.clone())
        .device_name(DEVICE)
        .connect_timeout(Duration::from_secs(3))
        .build()
        .unwrap();
    assert_eq!(client.connect_timeout(), Duration::from_secs(3));
    assert_eq!(client.device_name(), Some(DEVICE));
    let server = generate_keypair().unwrap();
    let offer = generate_offer().unwrap();
    let payload = PairingPayload {
        server_key: server.public,
        addresses: addrs(&["far", "near"]),
        offer: Some(offer),
    };
    // The link round-trips under the profile, as a pasted link would.
    let url = payload.url(client.profile()).unwrap();
    assert!(url.starts_with("hltest://"));
    let payload = PairingPayload::from_url(client.profile(), &url).unwrap();

    // Pair: the device's new key D in the vault, and an NK request that
    // tries the far address first.
    let key_name = format!("noise.static.{}", remote_id(&server.public));
    let d = client.vault().generate(&key_name).unwrap();
    let mut r = client.pair(&payload, &d).unwrap();
    let dials = drain_request(&mut r).dials;
    assert_eq!(dials, [payload.addresses[0].clone()]);
    r.handle_dialed(&dials[0], Err(ErrorKind::HostUnreachable));
    let dials = drain_request(&mut r).dials;
    assert_eq!(dials, [payload.addresses[1].clone()]);
    r.handle_dialed(&dials[0], Ok(()));
    let hello = drain_request(&mut r).bytes;
    let mut s = session(accept(&p, &server, &hello));
    let (_, events) = drain_session(&mut s);
    let [
        PairEvent::Request {
            words,
            key,
            offer: got,
            ..
        },
    ] = &events[..]
    else {
        panic!("{events:?}")
    };
    assert_eq!(*key, d);
    assert_eq!(*got, offer);
    assert_eq!(*words, r.words());
    s.ack(PairAck::Accepted {
        expires_in_secs: 60,
    })
    .unwrap();
    to_device(&mut s, &mut r);
    s.result(PairResult::Added).unwrap();
    let (_, re) = to_device(&mut s, &mut r);
    assert!(matches!(
        re[0],
        Event::Paired {
            result: PairResult::Added
        }
    ));
    let authorized = d;

    // Reconnect: IK with D from the vault, the first message, and messages
    // both ways, one longer than a frame.
    let mut c = client
        .connect(
            &server.public,
            &payload.addresses,
            &key_name,
            Some(b"hello"),
        )
        .unwrap();
    let dial = drain(&mut c).dials;
    c.handle_dialed(&dial[0], Ok(()));
    let hello = drain(&mut c);
    let mut s = link(accept(&p, &server, &hello.bytes));
    let (ce, se) = run(&mut c, &mut s, |peer| peer == &authorized);
    assert_eq!(ready_first(&ce).unwrap().0, &server.public);
    assert_eq!(ready_first(&se), Some((&authorized, &b"hello"[..])));
    let big: Vec<u8> = (0..2 * MAX_CHUNK + 100).map(|i| (i % 241) as u8).collect();
    assert_eq!(messages(carry(&mut c, &mut s, 2, &big)), [(2, big.clone())]);
    assert_eq!(messages(carry(&mut s, &mut c, 0, &big)), [(0, big)]);
    assert_eq!(
        messages(carry(&mut s, &mut c, 1, b"t")),
        [(1, b"t".to_vec())]
    );

    // A key the vault does not have cannot connect.
    assert!(matches!(
        client.connect(
            &server.public,
            &payload.addresses,
            "noise.static.missing",
            None
        ),
        Err(LinkError::Vault(VaultError::NotFound))
    ));
}
