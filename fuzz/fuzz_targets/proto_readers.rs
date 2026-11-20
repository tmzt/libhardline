#![no_main]
//! Every byte and text reader in libhardline-proto: only a panic fails.
use libfuzzer_sys::fuzz_target;
use libhardline_proto::*;

fuzz_target!(|bytes: &[u8]| {
    let p = Profile::builder().url_scheme("hltest").build().unwrap();
    let _ = PairRequest::from_bytes(bytes);
    let _ = PairAck::from_bytes(bytes);
    let _ = PairResult::from_bytes(bytes);
    let _ = PairingPayload::from_bytes(bytes);
    let _ = Frame::decode(bytes);
    if let Ok(s) = std::str::from_utf8(bytes) {
        let _ = PairingPayload::decode(&p, s);
        let _ = PairingPayload::from_url(&p, s);
        let _ = DeviceCode::decode(&p, s, &[1; KEY_LEN]);
    }
});
