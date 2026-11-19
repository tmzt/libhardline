//! Compatibility with flankr, the first user: its recorded bytes, and its
//! link encoding tests (pairing strings and URLs, device codes, words,
//! fingerprints, pairing messages), run under its profile.

use std::collections::HashMap;

use blake2::{Blake2s256, Digest};
use libhardline_proto::*;

const FIXTURES: &str = include_str!("fixtures/flankr.txt");

/// flankr's profile, `flankr1`, `flankrkey1` and the rest.
fn flankr() -> Profile {
    Profile::builder().url_scheme("flankr").build().unwrap()
}

fn fixtures() -> HashMap<&'static str, &'static str> {
    FIXTURES
        .lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
        .map(|l| l.split_once(" = ").unwrap())
        .collect()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn server_key() -> [u8; KEY_LEN] {
    std::array::from_fn(|i| (i as u8).wrapping_mul(7).wrapping_add(1))
}

fn device_key() -> [u8; KEY_LEN] {
    std::array::from_fn(|i| 0xA0 ^ i as u8)
}

fn offer() -> [u8; OFFER_LEN] {
    std::array::from_fn(|i| 0x30 + i as u8)
}

fn recorded_payload(offer: Option<[u8; OFFER_LEN]>) -> PairingPayload {
    PairingPayload {
        server_key: server_key(),
        addresses: vec!["box.example.test:7347".into(), "127.0.0.1:7347".into()],
        offer,
    }
}

const NAME: &str = "pixel-9.test_1";

#[test]
fn recorded_pairing_strings_and_urls_decode_and_re_encode() {
    let f = fixtures();
    let p = flankr();
    for (key, offer) in [("v3", Some(offer())), ("v2", None)] {
        let want = recorded_payload(offer);
        let bytes = unhex(f[format!("pairing_{key}_bytes").as_str()]);
        let string = f[format!("pairing_{key}_string").as_str()];
        let url = f[format!("pairing_{key}_url").as_str()];
        assert_eq!(PairingPayload::from_bytes(&bytes).unwrap(), want);
        assert_eq!(want.to_bytes().unwrap(), bytes);
        assert_eq!(PairingPayload::decode(&p, string).unwrap(), want);
        assert_eq!(want.encode(&p).unwrap(), string);
        assert_eq!(PairingPayload::decode(&p, url).unwrap(), want);
        assert_eq!(PairingPayload::from_url(&p, url).unwrap(), want);
        assert_eq!(want.url(&p).unwrap(), url);
    }
}

#[test]
fn the_recorded_device_code_decodes_and_re_encodes() {
    let f = fixtures();
    let p = flankr();
    let code = f["device_code"];
    let want = DeviceCode {
        key: device_key(),
        name: NAME.into(),
    };
    assert_eq!(DeviceCode::decode(&p, code, &server_key()).unwrap(), want);
    assert_eq!(want.encode(&p, &server_key()).unwrap(), code);
}

#[test]
fn the_recorded_words_and_identity_match() {
    let f = fixtures();
    let p = flankr();
    assert_eq!(
        pairing_words_text(&p, &server_key(), &offer(), &device_key()),
        f["pairing_words"]
    );
    assert_eq!(
        fingerprint_words_text(&server_key()),
        f["fingerprint_words"]
    );
    assert_eq!(remote_id(&server_key()), f["remote_id"]);
    assert_eq!(fingerprint_text(&server_key()), f["fingerprint_text"]);
}

#[test]
fn the_recorded_pairing_messages_decode_and_re_encode() {
    let f = fixtures();
    let request = PairRequest {
        device_key: device_key(),
        name: NAME.into(),
        offer: offer(),
    };
    let bytes = unhex(f["pair_request"]);
    assert_eq!(PairRequest::from_bytes(&bytes).unwrap(), request);
    assert_eq!(request.to_bytes().unwrap(), bytes);

    let accepted = PairAck::Accepted {
        expires_in_secs: 300,
    };
    let bytes = unhex(f["pair_ack_accepted_300"]);
    assert_eq!(PairAck::from_bytes(&bytes).unwrap(), accepted);
    assert_eq!(accepted.to_bytes(), bytes);
    for reason in [
        PairRefusal::WrongOffer,
        PairRefusal::Expired,
        PairRefusal::Busy,
        PairRefusal::Malformed,
    ] {
        let bytes = unhex(f[format!("pair_ack_refused_{}", reason.code()).as_str()]);
        assert_eq!(
            PairAck::from_bytes(&bytes).unwrap(),
            PairAck::Refused(reason)
        );
        assert_eq!(PairAck::Refused(reason).to_bytes(), bytes);
    }
    for result in [PairResult::Added, PairResult::Refused, PairResult::Expired] {
        let bytes = unhex(f[format!("pair_result_{}", result.code()).as_str()]);
        assert_eq!(PairResult::from_bytes(&bytes).unwrap(), result);
        assert_eq!(result.to_bytes(), bytes);
    }
}

#[test]
fn the_recorded_flag_bytes_and_frames_decode_and_re_encode() {
    let f = fixtures();
    // flankr's kinds: 0 JSON-RPC, 1 terminal, 2 blob.
    for (name, protocol, chunk) in [
        ("json", 0u8, &b"{\"jsonrpc\":\"2.0\"}"[..]),
        ("terminal", 1, &b"\x1b[0m"[..]),
        ("blob", 2, &[0u8, 1, 2, 255][..]),
    ] {
        for more in [false, true] {
            let which = if more { "more" } else { "last" };
            let flag = unhex(f[format!("flag_{name}_{which}").as_str()])[0];
            assert_eq!(Frame::flag(protocol, more), Ok(flag));
            assert_eq!(Frame::read_flag(flag), Ok((protocol, more)));
            let mut plain = vec![flag];
            plain.extend_from_slice(chunk);
            let frame = Frame::decode(&plain).unwrap();
            assert_eq!(
                frame,
                Frame {
                    protocol,
                    more,
                    chunk
                }
            );
            assert_eq!(frame.encode().unwrap(), plain);
        }
    }
}

// flankr's `link/tests.rs` encoding tests, under its profile. Keys come
// from a counter here, where flankr generated them, since this crate has
// no key generator.

fn key(seed: u8) -> [u8; KEY_LEN] {
    std::array::from_fn(|i| seed.wrapping_mul(31).wrapping_add(i as u8))
}

fn payload(server_key: [u8; KEY_LEN]) -> PairingPayload {
    PairingPayload {
        server_key,
        addresses: vec!["box.example.test:7347".into(), "127.0.0.1:7347".into()],
        offer: None,
    }
}

#[test]
fn pairing_string_round_trips() {
    let p = flankr();
    let server = key(1);
    let payload = payload(server);
    let s = payload.encode(&p).unwrap();
    assert!(s.starts_with("flankr1"));
    assert_eq!(PairingPayload::decode(&p, &s).unwrap(), payload);
    assert_eq!(
        PairingPayload::decode(&p, &format!(" {s}\n")).unwrap(),
        payload
    );
    // Version 2: the key and the addresses, nothing secret.
    let bytes = payload.to_bytes().unwrap();
    assert_eq!(bytes[0], 2);
    assert_eq!(&bytes[1..33], &server);
    assert_eq!(bytes.len(), 1 + 32 + 1 + (1 + 21) + (1 + 14) + 4);
}

/// `s` with the character at `at` changed, staying base58.
fn change_one(s: &str, at: usize) -> String {
    let c = s.as_bytes()[at];
    let swapped = if c == b'2' { '3' } else { '2' };
    let mut t = s.to_string();
    t.replace_range(at..at + 1, &swapped.to_string());
    t
}

#[test]
fn a_changed_character_fails_the_checksum() {
    let p = flankr();
    let s = payload([2; KEY_LEN]).encode(&p).unwrap();
    let mid = p.pairing_prefix.len() + (s.len() - p.pairing_prefix.len()) / 2;
    assert_eq!(
        PairingPayload::decode(&p, &change_one(&s, mid)),
        Err(PairingStringError::BadChecksum)
    );
}

#[test]
fn a_wrong_prefix_is_refused() {
    let p = flankr();
    let s = payload(key(3)).encode(&p).unwrap();
    let t = s.replacen("flankr1", "flankr2", 1);
    assert_eq!(
        PairingPayload::decode(&p, &t),
        Err(PairingStringError::BadPrefix)
    );
    assert_eq!(
        PairingPayload::decode(&p, &s["flankr1".len()..]),
        Err(PairingStringError::BadPrefix)
    );
}

/// A pairing string of `body` with its checksum recomputed.
fn with_checksum(mut body: Vec<u8>) -> String {
    let sum = Blake2s256::digest(&body);
    body.extend_from_slice(&sum[..4]);
    format!("flankr1{}", bs58::encode(&body).into_string())
}

#[test]
fn an_unknown_version_is_refused() {
    let p = flankr();
    let server = key(4);
    let mut bytes = payload(server).to_bytes().unwrap();
    bytes.truncate(bytes.len() - 4);
    bytes[0] = 4;
    assert_eq!(
        PairingPayload::decode(&p, &with_checksum(bytes)),
        Err(PairingStringError::UnknownVersion(4))
    );

    // A version 1 string, with its secret, expiry and name, is refused.
    let mut v1 = vec![1];
    v1.extend_from_slice(&server);
    v1.extend_from_slice(&[9; KEY_LEN]);
    v1.extend_from_slice(&1_792_000_000u32.to_be_bytes());
    v1.extend_from_slice(&[3, b's', b'2', b'3']);
    v1.extend_from_slice(&[1, 14]);
    v1.extend_from_slice(b"127.0.0.1:7347");
    assert_eq!(
        PairingPayload::decode(&p, &with_checksum(v1)),
        Err(PairingStringError::UnknownVersion(1))
    );
}

#[test]
fn bad_base58_and_short_payloads_are_refused() {
    let p = flankr();
    // '0', 'O', 'I' and 'l' are not in the Bitcoin alphabet.
    assert_eq!(
        PairingPayload::decode(&p, "flankr10OIl"),
        Err(PairingStringError::BadBase58)
    );
    assert_eq!(
        PairingPayload::decode(&p, "flankr1"),
        Err(PairingStringError::Malformed)
    );
    // Trailing bytes after the addresses.
    let mut bytes = payload(key(5)).to_bytes().unwrap();
    bytes.truncate(bytes.len() - 4);
    bytes.push(0);
    assert_eq!(
        PairingPayload::decode(&p, &with_checksum(bytes)),
        Err(PairingStringError::Malformed)
    );
}

#[test]
fn encoding_refuses_oversized_fields() {
    let p = flankr();
    let mut payload = payload(key(6));
    payload.addresses = vec!["x".repeat(256)];
    assert_eq!(payload.encode(&p), Err(PairingStringError::AddressTooLong));
    payload.addresses = vec!["a:1".to_string(); 256];
    assert_eq!(
        payload.encode(&p),
        Err(PairingStringError::TooManyAddresses)
    );
}

#[test]
fn the_pairing_url_names_the_remote_address_and_round_trips() {
    let p = flankr();
    let mut payload = payload(key(7));
    payload.addresses = vec!["127.0.0.1:7347".into(), "box.example.test:7347".into()];
    let url = payload.url(&p).unwrap();
    assert_eq!(
        url,
        format!(
            "flankr://box.example.test:7347/pair#{}",
            payload.encode(&p).unwrap()
        )
    );
    assert!(payload.has_remote_address());
    assert_eq!(
        PairingPayload::decode(&p, &format!("  {url}\n")).unwrap(),
        payload
    );

    // Loopback alone: the first address, and nothing remote.
    payload.addresses = vec![
        "127.0.0.1:7347".into(),
        "[::1]:7347".into(),
        "localhost:7347".into(),
    ];
    assert!(
        payload
            .url(&p)
            .unwrap()
            .starts_with("flankr://127.0.0.1:7347/pair#flankr1")
    );
    assert!(!payload.has_remote_address());

    payload.addresses.clear();
    assert_eq!(payload.url(&p), Err(PairingStringError::BadUrl));
}

#[test]
fn a_pairing_url_must_match_its_payload() {
    let p = flankr();
    let payload = payload(key(8));
    let s = payload.encode(&p).unwrap();
    for bad in [
        format!("flankr://other.example.test:7347/pair#{s}"),
        format!("flankr://box.example.test:7347/join#{s}"),
        "flankr://box.example.test:7347/pair".to_string(),
        format!("flankr://box.example.test:7347/pair#{}", &s[..s.len() - 1]),
    ] {
        assert!(PairingPayload::decode(&p, &bad).is_err(), "{bad}");
    }
    assert_eq!(
        PairingPayload::decode(&p, &format!("flankr://other.example.test:7347/pair#{s}")),
        Err(PairingStringError::BadUrl)
    );
    assert_eq!(
        PairingPayload::decode(&p, &format!("https://box.example.test:7347/pair#{s}")),
        Err(PairingStringError::BadPrefix)
    );
}

fn device(seed: u8, name: &str) -> DeviceCode {
    DeviceCode {
        key: key(seed),
        name: name.to_string(),
    }
}

#[test]
fn a_device_code_round_trips() {
    let p = flankr();
    let server = key(10);
    let d = device(11, "s23-ultra_1.a");
    let code = d.encode(&p, &server).unwrap();
    assert!(code.starts_with("flankrkey1"), "{code}");
    // About 60 characters for a short name.
    let short = device(12, "s23").encode(&p, &server).unwrap();
    assert!((60..=70).contains(&short.len()), "{} {short}", short.len());
    assert_eq!(DeviceCode::decode(&p, &code, &server).unwrap(), d);
    assert_eq!(
        DeviceCode::decode(&p, &format!("  {code}\n"), &server).unwrap(),
        d
    );
    // The layout: version 1, the key, the name; the checksum covers the
    // server's key first.
    let bytes = bs58::decode(&code["flankrkey1".len()..])
        .into_vec()
        .unwrap();
    assert_eq!(bytes[0], 1);
    assert_eq!(&bytes[1..33], &d.key);
    assert_eq!(usize::from(bytes[33]), d.name.len());
    assert_eq!(&bytes[34..bytes.len() - 4], d.name.as_bytes());
    let mut sum = Blake2s256::new();
    sum.update(server);
    sum.update(&bytes[..bytes.len() - 4]);
    assert_eq!(&bytes[bytes.len() - 4..], &sum.finalize()[..4]);
}

#[test]
fn a_device_code_for_another_server_is_refused() {
    let p = flankr();
    let code = device(13, "s23").encode(&p, &key(14)).unwrap();
    assert_eq!(
        DeviceCode::decode(&p, &code, &key(15)),
        Err(PairingStringError::BadChecksum)
    );
}

#[test]
fn a_mistyped_device_code_is_refused() {
    let p = flankr();
    let server = [2; KEY_LEN];
    let code = DeviceCode {
        key: [5; KEY_LEN],
        name: "s23".into(),
    }
    .encode(&p, &server)
    .unwrap();
    let mid = p.device_code_prefix.len() + (code.len() - p.device_code_prefix.len()) / 2;
    assert_eq!(
        DeviceCode::decode(&p, &change_one(&code, mid), &server),
        Err(PairingStringError::BadChecksum)
    );
    assert_eq!(
        DeviceCode::decode(&p, &code.replacen("flankrkey1", "flankrkey2", 1), &server),
        Err(PairingStringError::BadPrefix)
    );
    // A pairing string is not a device code, nor the other way round.
    let pairing = payload(server).encode(&p).unwrap();
    assert_eq!(
        DeviceCode::decode(&p, &pairing, &server),
        Err(PairingStringError::BadPrefix)
    );
    assert_eq!(
        PairingPayload::decode(&p, &code),
        Err(PairingStringError::BadPrefix)
    );
}

#[test]
fn a_bad_device_name_is_refused() {
    let p = flankr();
    let server = key(16);
    for bad in ["", "has space", "slash/", "ünï", &"x".repeat(33)] {
        assert!(!DeviceCode::valid_name(bad), "{bad}");
        assert_eq!(
            device(17, bad).encode(&p, &server),
            Err(PairingStringError::BadName),
            "{bad}"
        );
    }
    assert!(DeviceCode::valid_name(&"x".repeat(32)));

    // A code that carries a bad name, with a good checksum, is refused.
    let mut body = vec![1];
    body.extend_from_slice(&[7u8; KEY_LEN]);
    body.extend_from_slice(&[2, b'a', b' ']);
    let mut sum = Blake2s256::new();
    sum.update(server);
    sum.update(&body);
    body.extend_from_slice(&sum.finalize()[..4]);
    let code = format!("flankrkey1{}", bs58::encode(&body).into_string());
    assert_eq!(
        DeviceCode::decode(&p, &code, &server),
        Err(PairingStringError::BadName)
    );
}

#[test]
fn pairing_messages_round_trip() {
    let request = PairRequest {
        device_key: [7; KEY_LEN],
        name: "s23.ultra_1".into(),
        offer: std::array::from_fn(|i| i as u8),
    };
    let bytes = request.to_bytes().unwrap();
    assert_eq!(bytes[0], PAIR_MESSAGE_VERSION);
    assert_eq!(bytes.len(), 1 + KEY_LEN + 1 + 11 + OFFER_LEN);
    assert_eq!(PairRequest::from_bytes(&bytes).unwrap(), request);

    for ack in [
        PairAck::Accepted { expires_in_secs: 0 },
        PairAck::Accepted {
            expires_in_secs: 300,
        },
        PairAck::Accepted {
            expires_in_secs: u16::MAX,
        },
        PairAck::Refused(PairRefusal::WrongOffer),
        PairAck::Refused(PairRefusal::Expired),
        PairAck::Refused(PairRefusal::Busy),
        PairAck::Refused(PairRefusal::Malformed),
    ] {
        assert_eq!(PairAck::from_bytes(&ack.to_bytes()).unwrap(), ack);
    }
    assert_eq!(
        PairAck::Accepted {
            expires_in_secs: 300
        }
        .to_bytes(),
        [1, 0, 0x01, 0x2C]
    );
    assert_eq!(PairAck::Refused(PairRefusal::Busy).to_bytes(), [1, 1, 3]);

    for result in [PairResult::Added, PairResult::Refused, PairResult::Expired] {
        assert_eq!(PairResult::from_bytes(&result.to_bytes()).unwrap(), result);
    }
    assert_eq!(PairResult::Expired.to_bytes(), [1, 2]);
}

#[test]
fn bad_pairing_messages_are_refused() {
    let good = PairRequest {
        device_key: [7; KEY_LEN],
        name: "phone".into(),
        offer: [1; OFFER_LEN],
    };
    let bytes = good.to_bytes().unwrap();
    // Short, long, another version.
    assert_eq!(
        PairRequest::from_bytes(&bytes[..bytes.len() - 1]),
        Err(PairMessageError::Malformed)
    );
    let mut long = bytes.clone();
    long.push(0);
    assert_eq!(
        PairRequest::from_bytes(&long),
        Err(PairMessageError::Malformed)
    );
    let mut v2 = bytes.clone();
    v2[0] = 2;
    assert_eq!(
        PairRequest::from_bytes(&v2),
        Err(PairMessageError::UnknownVersion(2))
    );
    assert_eq!(
        PairRequest::from_bytes(&[]),
        Err(PairMessageError::Malformed)
    );
    // Names: empty, a bad character, too long; both ways.
    for name in ["", "a/b", &"x".repeat(DEVICE_NAME_MAX + 1)] {
        let bad = PairRequest {
            name: name.to_string(),
            ..good.clone()
        };
        assert_eq!(bad.to_bytes(), Err(PairMessageError::BadName));
    }
    let mut empty_name = vec![PAIR_MESSAGE_VERSION];
    empty_name.extend_from_slice(&[7; KEY_LEN]);
    empty_name.push(0);
    empty_name.extend_from_slice(&[1; OFFER_LEN]);
    assert_eq!(
        PairRequest::from_bytes(&empty_name),
        Err(PairMessageError::BadName)
    );

    assert_eq!(
        PairAck::from_bytes(&[1, 1, 9]),
        Err(PairMessageError::UnknownCode(9))
    );
    assert_eq!(
        PairAck::from_bytes(&[1, 7, 0]),
        Err(PairMessageError::UnknownCode(7))
    );
    assert_eq!(
        PairAck::from_bytes(&[1, 0, 1]),
        Err(PairMessageError::Malformed)
    );
    assert_eq!(
        PairAck::from_bytes(&[2, 0, 0, 0]),
        Err(PairMessageError::UnknownVersion(2))
    );
    assert_eq!(PairAck::from_bytes(&[]), Err(PairMessageError::Malformed));
    assert_eq!(
        PairResult::from_bytes(&[1, 3]),
        Err(PairMessageError::UnknownCode(3))
    );
    assert_eq!(
        PairResult::from_bytes(&[1]),
        Err(PairMessageError::Malformed)
    );
    assert_eq!(
        PairResult::from_bytes(&[1, 0, 0]),
        Err(PairMessageError::Malformed)
    );
    assert_eq!(
        PairResult::from_bytes(&[0, 0]),
        Err(PairMessageError::UnknownVersion(0))
    );
}
