#![no_main]
//! The receiver's decrypted-frame path, from outside the crate: the harness
//! is the server, a plain snow IK responder built from the public profile
//! (prologue_for(MODE_RECONNECT)), and encrypts fuzzer-chosen flag bytes
//! and chunks to a real client Connection. No raw-send hook is needed.
use libfuzzer_sys::fuzz_target;
use libhardline_core::*;
use libhardline_proto::*;

fn framed(m: &[u8]) -> Vec<u8> {
    let mut v = (m.len() as u16).to_be_bytes().to_vec();
    v.extend_from_slice(m);
    v
}

fn drain(c: &mut Connection) -> (Vec<u8>, Vec<Event>) {
    let (mut b, mut e) = (Vec::new(), Vec::new());
    while let Some(o) = c.poll_output() {
        match o {
            Output::Transmit(x) => b.extend(x),
            Output::Event(x) => e.push(x),
            _ => {}
        }
    }
    (b, e)
}

fuzz_target!(|data: &[u8]| {
    let p = Profile::builder().url_scheme("hltest").build().unwrap();
    let server = StaticKeypair::from_private([7; KEY_LEN]).unwrap();
    let client = StaticKeypair::from_private([9; KEY_LEN]).unwrap();
    let mut c = Connection::client(&p, client, &server.public, None).unwrap();
    let (hello, _) = drain(&mut c);
    assert_eq!(hello[0], MODE_RECONNECT);
    let mut hs = snow::Builder::new(RECONNECT_PATTERN.parse().unwrap())
        .local_private_key(&server.private)
        .unwrap()
        .prologue(&p.prologue_for(MODE_RECONNECT))
        .unwrap()
        .build_responder()
        .unwrap();
    let mut buf = vec![0u8; MAX_FRAME];
    hs.read_message(&hello[3..], &mut buf).unwrap();
    let n = hs.write_message(&[], &mut buf).unwrap();
    c.handle_input(&framed(&buf[..n])).unwrap();
    assert!(c.is_open(), "the handshake from the public API must open");
    drain(&mut c);
    let mut noise = hs.into_transport_mode().unwrap();

    // Input: repeated [flag][len_hi][len_lo][chunk...], each len capped at
    // MAX_CHUNK and at what is left. With len_hi's high bit set, the chunk
    // is the next byte repeated len times instead, so a short input can
    // reassemble a message near MAX_MESSAGE.
    let mut rest = data;
    let mut closed_seen = false;
    while rest.len() >= 3 {
        let flag = rest[0];
        let raw = u16::from_be_bytes([rest[1] & 0x7f, rest[2]]) as usize;
        let pad = rest[1] & 0x80 != 0;
        rest = &rest[3..];
        let mut pt = vec![flag];
        if pad {
            pt.resize(1 + raw.min(MAX_CHUNK), rest.first().copied().unwrap_or(0));
        } else {
            let k = raw.min(rest.len()).min(MAX_CHUNK);
            pt.extend_from_slice(&rest[..k]);
            rest = &rest[k..];
        }
        let n = noise.write_message(&pt, &mut buf).unwrap();
        let was_closed = c.is_closed();
        let r = c.handle_input(&framed(&buf[..n]));
        if was_closed {
            assert!(matches!(r, Err(LinkError::Closed)));
        }
        for e in drain(&mut c).1 {
            assert!(!closed_seen, "an event after the close: {e:?}");
            match e {
                Event::Message { bytes, .. } => {
                    assert!(bytes.len() <= MAX_MESSAGE);
                }
                Event::Closed(_) => closed_seen = true,
                other => panic!("unexpected event {other:?}"),
            }
        }
    }
});
