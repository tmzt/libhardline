//! The receiver against random frame sequences: random flag bytes (every
//! reserved-bit combination, all 16 protocol nibbles, either *more* bit),
//! random chunk sizes up to [`MAX_CHUNK`], protocol changes mid-message,
//! and now and then a message reassembled past [`MAX_MESSAGE`]. A small
//! reference model, written from the frame rules rather than from the
//! receiver, says what the receiver must deliver and where it must close;
//! the receiver must match it exactly.
//!
//! Deterministic: the cases come from a fixed seed. `HARDLINE_RECV_FUZZ_CASES`
//! sets how many (default [`DEFAULT_CASES`]); `HARDLINE_RECV_FUZZ_SEED` sets
//! the seed. A failure names its case and seed.

use super::*;

const DEFAULT_CASES: u64 = 300;
const DEFAULT_SEED: u64 = 0x6866_7a7a_5f72_6563;
/// One case in this many reassembles a message past [`MAX_MESSAGE`]. It
/// needs over 1 MiB of frames, so it is kept rare.
const OVERSIZE_EVERY: u64 = 97;

/// SplitMix64: small, seedable, good enough to pick frames.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// A number in `0..n`.
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    /// True `percent` times in 100.
    fn chance(&mut self, percent: u64) -> bool {
        self.below(100) < percent
    }

    fn byte(&mut self) -> u8 {
        self.next() as u8
    }

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(len + 8);
        while out.len() < len {
            out.extend_from_slice(&self.next().to_le_bytes());
        }
        out.truncate(len);
        out
    }
}

fn env_u64(name: &str, default: u64) -> u64 {
    match std::env::var(name) {
        Ok(v) => v
            .parse()
            .unwrap_or_else(|_| panic!("{name} must be a number")),
        Err(_) => default,
    }
}

/// How the receiver must end a case.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum End {
    /// Still open.
    Open,
    /// Closed with [`LinkError::BadFrame`] on frame `n` (0-based).
    BadFrame(usize),
    /// Closed with [`LinkError::MessageTooLarge`] on frame `n`.
    TooLarge(usize),
}

/// What the frame rules say a receiver does with `frames`, each a flag
/// byte and a chunk: the messages it delivers, in order, and how it ends.
///
/// A message is its frames' chunks up to the first whose *more* bit
/// (bit 0) is clear. A flag byte with a reserved bit (bits 1-3) set, or
/// protocol nibble 15, is a bad frame; so is a frame whose protocol is
/// not the one its message started with. A frame that would take its
/// message past `MAX_MESSAGE` bytes closes the link as too large, and
/// that check comes first: a frame both too large and malformed is too
/// large. Nothing is read after the frame that closes the link.
fn model(frames: &[(u8, Vec<u8>)]) -> (Vec<(u16, Vec<u8>)>, End) {
    let mut delivered = Vec::new();
    let mut partial: Option<(u8, Vec<u8>)> = None;
    for (n, (flag, chunk)) in frames.iter().enumerate() {
        let have = partial.as_ref().map_or(0, |(_, b)| b.len());
        if have + chunk.len() > MAX_MESSAGE {
            return (delivered, End::TooLarge(n));
        }
        let protocol = flag >> 4;
        let reserved = flag & 0b0000_1110 != 0;
        let more = flag & 1 == 1;
        if reserved || protocol == 15 {
            return (delivered, End::BadFrame(n));
        }
        let (started, bytes) = partial.get_or_insert_with(|| (protocol, Vec::new()));
        if *started != protocol {
            return (delivered, End::BadFrame(n));
        }
        bytes.extend_from_slice(chunk);
        if !more {
            let (p, bytes) = partial.take().unwrap();
            delivered.push((u16::from(p), bytes));
        }
    }
    (delivered, End::Open)
}

/// A flag byte off the well-formed path: any byte at all, or one of the
/// two ways a byte goes wrong (protocol nibble 15; a reserved bit set),
/// which any byte alone would reach too rarely.
fn odd_flag(rng: &mut Rng) -> u8 {
    let more = rng.below(2) as u8;
    match rng.below(3) {
        0 => rng.byte(),
        1 => 0xF0 | more,
        _ => (rng.below(15) as u8) << 4 | 1 << (1 + rng.below(3)) | more,
    }
}

/// A chunk length: mostly small, sometimes up to a whole frame.
fn chunk_len(rng: &mut Rng) -> usize {
    match rng.below(100) {
        0..=59 => rng.below(17) as usize,
        60..=89 => rng.below(513) as usize,
        90..=95 => rng.below(MAX_CHUNK as u64 + 1) as usize,
        96..=97 => MAX_CHUNK,
        _ => 0,
    }
}

/// Random frames. Most carry a well-formed flag byte that continues the
/// message in progress; some switch protocol mid-message, and some are
/// any byte at all, at rates chosen per call so that some sequences are
/// clean and others close early. Frames go on after one that must close
/// the link.
fn random_frames(rng: &mut Rng, out: &mut Vec<(u8, Vec<u8>)>) {
    let any_byte = [0, 2, 8, 25][rng.below(4) as usize];
    let switch = [0, 3, 15][rng.below(3) as usize];
    // The protocol of the message in progress, as a well-formed sender
    // would see it; only steers the choice of flag bytes.
    let mut open: Option<u8> = None;
    for _ in 0..1 + rng.below(16) {
        let flag = if rng.chance(any_byte) {
            odd_flag(rng)
        } else {
            let protocol = match open {
                Some(p) if !rng.chance(switch) => p,
                _ => rng.below(15) as u8,
            };
            let more = rng.chance(50);
            open = more.then_some(protocol);
            protocol << 4 | u8::from(more)
        };
        let len = chunk_len(rng);
        out.push((flag, rng.bytes(len)));
    }
}

/// A message reassembled to just under, at, or past [`MAX_MESSAGE`]:
/// whole frames, then a last one of a random size near the limit, its
/// flag byte usually well-formed.
fn near_limit_message(rng: &mut Rng, out: &mut Vec<(u8, Vec<u8>)>) {
    let protocol = rng.below(15) as u8;
    let more = protocol << 4 | 1;
    let full = vec![rng.byte(); MAX_CHUNK];
    let whole = MAX_MESSAGE / MAX_CHUNK;
    for _ in 0..whole {
        out.push((more, full.clone()));
    }
    let room = MAX_MESSAGE - whole * MAX_CHUNK;
    let last = match rng.below(4) {
        0 => room,
        1 => room + 1,
        2 => room - 1,
        _ => room + 1 + rng.below((MAX_CHUNK - room) as u64) as usize,
    };
    let flag = if rng.chance(70) {
        protocol << 4
    } else {
        odd_flag(rng)
    };
    out.push((flag, rng.bytes(last)));
}

/// Feeds `bytes` to `b` in random pieces, as a transport might deliver
/// them. Once the link closes, input is refused as [`LinkError::Closed`].
fn feed(rng: &mut Rng, b: &mut Connection, bytes: &[u8], events: &mut Vec<Event>) {
    let mut rest = bytes;
    while !rest.is_empty() {
        let cut = if rng.chance(50) {
            rest.len()
        } else {
            1 + rng.below(rest.len() as u64) as usize
        };
        let (piece, tail) = rest.split_at(cut);
        rest = tail;
        if b.is_closed() {
            assert!(matches!(b.handle_input(piece), Err(LinkError::Closed)));
        } else {
            b.handle_input(piece).unwrap();
        }
        events.extend(drain(b).events);
    }
}

/// What the receiver did: the messages it delivered and whether, and
/// why, it closed. Any other event, or anything after the close, fails.
fn observed(events: Vec<Event>) -> (Vec<(u16, Vec<u8>)>, Option<LinkError>) {
    let mut delivered = Vec::new();
    let mut close = None;
    for e in events {
        assert!(close.is_none(), "an event after the close: {e:?}");
        match e {
            Event::Message { protocol, bytes } => delivered.push((protocol, bytes)),
            Event::Closed(CloseReason::Error(err)) => close = Some(err),
            other => panic!("an unexpected event: {other:?}"),
        }
    }
    (delivered, close)
}

/// A short account of messages, so a failure does not print megabytes.
fn summary(messages: &[(u16, Vec<u8>)]) -> Vec<(u16, usize)> {
    messages.iter().map(|(p, b)| (*p, b.len())).collect()
}

fn run_case(case: u64, seed: u64) {
    let mut rng = Rng(seed ^ case.wrapping_mul(0xa076_1d64_78bd_642f));
    let mut frames = Vec::new();
    if case % OVERSIZE_EVERY == OVERSIZE_EVERY / 2 {
        if rng.chance(50) {
            random_frames(&mut rng, &mut frames);
        }
        near_limit_message(&mut rng, &mut frames);
        if rng.chance(50) {
            random_frames(&mut rng, &mut frames);
        }
    } else {
        random_frames(&mut rng, &mut frames);
    }
    let (want, end) = model(&frames);

    let (mut a, mut b) = connected();
    let raw: Vec<(u8, &[u8])> = frames.iter().map(|(f, c)| (*f, c.as_slice())).collect();
    a.send_raw_frames(&raw);
    let bytes = drain(&mut a).bytes;
    let mut events = Vec::new();
    feed(&mut rng, &mut b, &bytes, &mut events);
    let (got, close) = observed(events);

    let flags: Vec<String> = frames
        .iter()
        .map(|(f, c)| format!("{f:#04x}/{}", c.len()))
        .collect();
    let what = format!("case {case} seed {seed:#x}, frames {flags:?}, want {end:?}");
    assert_eq!(summary(&got), summary(&want), "{what}");
    assert!(got == want, "{what}: message bytes differ");
    match (end, close) {
        (End::Open, None) => assert!(b.is_open(), "{what}"),
        (End::BadFrame(_), Some(LinkError::BadFrame))
        | (End::TooLarge(_), Some(LinkError::MessageTooLarge)) => {
            assert!(b.is_closed(), "{what}");
            assert!(matches!(b.send(0, b"x"), Err(LinkError::Closed)), "{what}");
        }
        (_, close) => panic!("{what}: closed with {close:?}"),
    }
}

#[test]
fn the_receiver_matches_the_frame_rules_on_random_frames() {
    let cases = env_u64("HARDLINE_RECV_FUZZ_CASES", DEFAULT_CASES);
    let seed = env_u64("HARDLINE_RECV_FUZZ_SEED", DEFAULT_SEED);
    for case in 0..cases {
        run_case(case, seed);
    }
}

/// The model's own corners, so a wrong model cannot hide a wrong receiver.
#[test]
fn the_reference_model_follows_the_frame_rules() {
    let f = |flag: u8, chunk: &[u8]| (flag, chunk.to_vec());
    assert_eq!(
        model(&[f(0x01, b"ab"), f(0x00, b"c"), f(0x20, b"")]),
        (vec![(0, b"abc".to_vec()), (2, Vec::new())], End::Open)
    );
    assert_eq!(model(&[f(0x10, b"a"), f(0x02, b"")]).1, End::BadFrame(1));
    assert_eq!(model(&[f(0xF0, b"a")]).1, End::BadFrame(0));
    assert_eq!(model(&[f(0x11, b"a"), f(0x00, b"b")]).1, End::BadFrame(1));
    assert_eq!(model(&[f(0x11, b"a")]), (Vec::new(), End::Open));
    let full = vec![0u8; MAX_CHUNK];
    let mut frames = vec![(0x01, full); MAX_MESSAGE / MAX_CHUNK];
    let room = MAX_MESSAGE - frames.len() * MAX_CHUNK;
    frames.push((0x00, vec![0; room]));
    assert_eq!(model(&frames).0[0].1.len(), MAX_MESSAGE);
    frames.last_mut().unwrap().1.push(0);
    assert_eq!(model(&frames).1, End::TooLarge(frames.len() - 1));
    frames.last_mut().unwrap().0 = 0xFF;
    assert_eq!(model(&frames).1, End::TooLarge(frames.len() - 1));
}

/// The flag bytes `send` writes: protocol 0, 1 and 2, more (`0x01`,
/// `0x11`, `0x21`) on every frame but the last (`0x00`, `0x10`, `0x20`).
/// Read with a bare Noise transport, so the receiver's checks play no part.
#[test]
fn send_writes_the_protocol_and_more_bit_in_the_flag_byte() {
    let p = hltest();
    let server = generate_keypair().unwrap();
    let client = generate_keypair().unwrap();
    let mut c = Connection::client(&p, client, &server.public, None).unwrap();
    let hello = drain(&mut c).bytes;
    let mut hs = crate::handshake::ik_responder(&p, Arc::new(server)).unwrap();
    let mut buf = vec![0u8; MAX_FRAME];
    hs.read_message(&hello[3..], &mut buf).unwrap();
    let n = hs.write_message(&[], &mut buf).unwrap();
    c.handle_input(&framed(&buf[..n]).unwrap()).unwrap();
    assert!(c.is_open());
    drain(&mut c);
    let mut noise = hs.into_transport_mode().unwrap();

    let mut flags = |c: &mut Connection, protocol: u16, len: usize| -> Vec<u8> {
        c.send(protocol, &vec![9u8; len]).unwrap();
        let bytes = drain(c).bytes;
        let mut rest = &bytes[..];
        let mut out = Vec::new();
        while !rest.is_empty() {
            let len = usize::from(u16::from_be_bytes([rest[0], rest[1]]));
            let n = noise.read_message(&rest[2..2 + len], &mut buf).unwrap();
            assert!(n >= 1);
            out.push(buf[0]);
            rest = &rest[2 + len..];
        }
        out
    };
    for (protocol, last, more) in [(0u16, 0x00u8, 0x01u8), (1, 0x10, 0x11), (2, 0x20, 0x21)] {
        assert_eq!(flags(&mut c, protocol, 3), [last], "protocol {protocol}");
        assert_eq!(
            flags(&mut c, protocol, 2 * MAX_CHUNK + 1),
            [more, more, last],
            "protocol {protocol}"
        );
    }
}
