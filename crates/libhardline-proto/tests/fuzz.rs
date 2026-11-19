//! No reader panics on random or truncated bytes. A seeded generator, so
//! a failure repeats.

use libhardline_proto::*;

/// xorshift64*: small, seeded, good enough to scatter bytes.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }

    fn bytes(&mut self, max: usize) -> Vec<u8> {
        let len = self.below(max + 1);
        (0..len).map(|_| self.next() as u8).collect()
    }
}

const ROUNDS: usize = 20_000;

fn profile() -> Profile {
    Profile::builder().url_scheme("hltest").build().unwrap()
}

/// Every byte reader in the crate, on `bytes`. Only a panic fails.
fn read_all(p: &Profile, bytes: &[u8]) {
    let _ = PairRequest::from_bytes(bytes);
    let _ = PairAck::from_bytes(bytes);
    let _ = PairResult::from_bytes(bytes);
    let _ = PairRequestV1::from_bytes(bytes);
    let _ = PairAckAcceptedV1::from_bytes(bytes);
    let _ = PairAckRefusedV1::from_bytes(bytes);
    let _ = PairResultV1::from_bytes(bytes);
    let _ = DeviceCodeV1::from_bytes(bytes);
    let _ = PairingPayload::from_bytes(bytes);
    let _ = Frame::decode(bytes);
    if let Some(&b) = bytes.first() {
        let _ = Frame::read_flag(b);
    }
    // The same bytes as base58 text, and as text.
    let b58 = bs58::encode(bytes).into_string();
    let _ = PairingPayload::decode(p, &format!("{}{b58}", p.pairing_prefix));
    let _ = DeviceCode::decode(p, &format!("{}{b58}", p.device_code_prefix), &[1; KEY_LEN]);
    if let Ok(s) = std::str::from_utf8(bytes) {
        let _ = PairingPayload::decode(p, s);
        let _ = PairingPayload::from_url(p, &format!("hltest://{s}"));
    }
}

/// One valid encoding of every message, to truncate and flip.
fn valid(p: &Profile) -> Vec<Vec<u8>> {
    let payload = PairingPayload {
        server_key: [3; KEY_LEN],
        addresses: vec!["a.example.test:1".into(), "127.0.0.1:2".into()],
        offer: Some([4; OFFER_LEN]),
    };
    let code = DeviceCode {
        key: [5; KEY_LEN],
        name: "dev".into(),
    }
    .encode(p, &[1; KEY_LEN])
    .unwrap();
    vec![
        PairRequest {
            device_key: [6; KEY_LEN],
            name: "dev".into(),
            offer: [7; OFFER_LEN],
        }
        .to_bytes()
        .unwrap(),
        PairAck::Accepted {
            expires_in_secs: 60,
        }
        .to_bytes(),
        PairAck::Refused(PairRefusal::Busy).to_bytes(),
        PairResult::Added.to_bytes(),
        payload.to_bytes().unwrap(),
        PairingPayload {
            offer: None,
            ..payload.clone()
        }
        .to_bytes()
        .unwrap(),
        bs58::decode(&code[p.device_code_prefix.len()..])
            .into_vec()
            .unwrap(),
        Frame {
            protocol: 3,
            more: true,
            chunk: b"chunk",
        }
        .encode()
        .unwrap(),
    ]
}

#[test]
fn random_bytes_never_panic() {
    let p = profile();
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    for _ in 0..ROUNDS {
        let bytes = rng.bytes(96);
        read_all(&p, &bytes);
    }
}

#[test]
fn truncated_and_flipped_messages_never_panic() {
    let p = profile();
    let mut rng = Rng(0xD1B5_4A32_D192_ED03);
    for msg in valid(&p) {
        for cut in 0..=msg.len() {
            read_all(&p, &msg[..cut]);
        }
        for _ in 0..ROUNDS / 10 {
            let mut m = msg.clone();
            let at = rng.below(m.len());
            m[at] ^= 1 << rng.below(8);
            read_all(&p, &m);
        }
    }
}

#[test]
fn every_message_round_trips() {
    let p = profile();
    let mut rng = Rng(0x0123_4567_89AB_CDEF);
    for _ in 0..1000 {
        let key: [u8; KEY_LEN] = std::array::from_fn(|_| rng.next() as u8);
        let offer: [u8; OFFER_LEN] = std::array::from_fn(|_| rng.next() as u8);
        let name: String = (0..1 + rng.below(DEVICE_NAME_MAX))
            .map(|_| b"abcXYZ019-_."[rng.below(12)] as char)
            .collect();
        let request = PairRequest {
            device_key: key,
            name: name.clone(),
            offer,
        };
        assert_eq!(
            PairRequest::from_bytes(&request.to_bytes().unwrap()),
            Ok(request)
        );
        let ack = PairAck::Accepted {
            expires_in_secs: rng.next() as u16,
        };
        assert_eq!(PairAck::from_bytes(&ack.to_bytes()), Ok(ack));
        let code = DeviceCode { key, name };
        let text = code.encode(&p, &offer_key(&offer)).unwrap();
        assert_eq!(DeviceCode::decode(&p, &text, &offer_key(&offer)), Ok(code));
        let addresses = (0..rng.below(4))
            .map(|i| format!("h{i}.example.test:{}", rng.next() as u16))
            .collect();
        let payload = PairingPayload {
            server_key: key,
            addresses,
            offer: (rng.next() & 1 == 1).then_some(offer),
        };
        assert_eq!(
            PairingPayload::decode(&p, &payload.encode(&p).unwrap()),
            Ok(payload.clone())
        );
        if !payload.addresses.is_empty() {
            assert_eq!(
                PairingPayload::from_url(&p, &payload.url(&p).unwrap()),
                Ok(payload)
            );
        }
        let chunk = rng.bytes(64);
        let frame = Frame {
            protocol: rng.below(15) as u8,
            more: rng.next() & 1 == 1,
            chunk: &chunk,
        };
        assert_eq!(Frame::decode(&frame.encode().unwrap()), Ok(frame));
    }
    for reason in [
        PairRefusal::WrongOffer,
        PairRefusal::Expired,
        PairRefusal::Busy,
        PairRefusal::Malformed,
    ] {
        let ack = PairAck::Refused(reason);
        assert_eq!(PairAck::from_bytes(&ack.to_bytes()), Ok(ack));
    }
    for result in [PairResult::Added, PairResult::Refused, PairResult::Expired] {
        assert_eq!(PairResult::from_bytes(&result.to_bytes()), Ok(result));
    }
}

/// A server key made from an offer, so each round has its own.
fn offer_key(offer: &[u8; OFFER_LEN]) -> [u8; KEY_LEN] {
    std::array::from_fn(|i| offer[i % OFFER_LEN] ^ i as u8)
}
