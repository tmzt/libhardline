//! Round-trips under an invented app's profile, `hltest`.

use libhardline_proto::*;

fn hltest() -> Profile {
    Profile::builder().url_scheme("hltest").build().unwrap()
}

fn payload() -> PairingPayload {
    PairingPayload {
        server_key: [0x11; KEY_LEN],
        addresses: vec!["127.0.0.1:7347".into(), "host.example.test:7347".into()],
        offer: Some([0x22; OFFER_LEN]),
    }
}

#[test]
fn a_pairing_url_round_trips() {
    let p = hltest();
    let payload = payload();
    let url = payload.url(&p).unwrap();
    assert!(
        url.starts_with("hltest://host.example.test:7347/pair#hltest1"),
        "{url}"
    );
    assert_eq!(PairingPayload::decode(&p, &url).unwrap(), payload);
    assert_eq!(PairingPayload::from_url(&p, &url).unwrap(), payload);
    let string = payload.encode(&p).unwrap();
    assert_eq!(PairingPayload::decode(&p, &string).unwrap(), payload);
    // from_url wants the URL.
    assert_eq!(
        PairingPayload::from_url(&p, &string),
        Err(PairingStringError::BadUrl)
    );
}

#[test]
fn a_device_code_round_trips() {
    let p = hltest();
    let code = DeviceCode {
        key: [0x33; KEY_LEN],
        name: "tablet-2".into(),
    };
    let text = code.encode(&p, &[0x11; KEY_LEN]).unwrap();
    assert!(text.starts_with("hltestkey1"), "{text}");
    assert_eq!(
        DeviceCode::decode(&p, &text, &[0x11; KEY_LEN]).unwrap(),
        code
    );
}

#[test]
fn the_words_round_trip_and_depend_on_the_profile() {
    let p = hltest();
    let server = [0x11; KEY_LEN];
    let offer = [0x22; OFFER_LEN];
    let device = [0x33; KEY_LEN];
    let words = pairing_words(&p, &server, &offer, &device);
    assert_eq!(words, pairing_words(&p, &server, &offer, &device));
    assert_eq!(
        pairing_words_text(&p, &server, &offer, &device),
        words.join(" ")
    );
    let other = Profile::builder().url_scheme("hlother").build().unwrap();
    assert_ne!(words, pairing_words(&other, &server, &offer, &device));
}

#[test]
fn another_profile_cannot_read_the_strings() {
    let p = hltest();
    let other = Profile::builder().url_scheme("hlother").build().unwrap();
    let payload = payload();
    assert_eq!(
        PairingPayload::decode(&other, &payload.encode(&p).unwrap()),
        Err(PairingStringError::BadPrefix)
    );
    // Another scheme's URL is read as a bare string, which it is not.
    assert_eq!(
        PairingPayload::decode(&other, &payload.url(&p).unwrap()),
        Err(PairingStringError::BadPrefix)
    );
    let code = DeviceCode {
        key: [0x33; KEY_LEN],
        name: "tablet-2".into(),
    }
    .encode(&p, &[0x11; KEY_LEN])
    .unwrap();
    assert_eq!(
        DeviceCode::decode(&other, &code, &[0x11; KEY_LEN]),
        Err(PairingStringError::BadPrefix)
    );
}
