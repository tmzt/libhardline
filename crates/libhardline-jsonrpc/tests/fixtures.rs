//! `JsonRpc::on(0)` round-trips today's envelope fixtures.
//!
//! The files in `tests/fixtures/` were written by flankr's own
//! `libflankr_proto::envelope` types (libflankr_proto 0.5.16, flankr at
//! 349ed92) with `serde_json::to_vec`, as flankr puts JSON-RPC on its
//! link: a request (`hello` with flankr's `HelloParams`), requests with a
//! string id and with no params, a notification, a response (flankr's
//! `HelloResult`) and two errors.

use libhardline_jsonrpc::{
    ErrorObject, Id, Incoming, JsonRpc, Notification, Request, Response, codes,
};
use serde_json::json;

fn fixture(name: &str) -> Vec<u8> {
    let path = format!("{}/tests/fixtures/{name}.json", env!("CARGO_MANIFEST_DIR"));
    std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

const FLANKR: JsonRpc = JsonRpc::on(0);

/// Decodes the fixture on protocol 0, re-encodes it, and expects the same
/// bytes; then returns what it decoded.
fn round_trip(name: &str) -> Incoming {
    let bytes = fixture(name);
    let incoming = FLANKR.decode(0, &bytes).unwrap();
    let (protocol, again) = FLANKR.encode(&incoming).unwrap();
    assert_eq!(protocol, 0);
    assert_eq!(
        String::from_utf8_lossy(&again),
        String::from_utf8_lossy(&bytes),
        "{name}"
    );
    incoming
}

#[test]
fn a_request_built_here_is_flankrs_bytes() {
    let params = json!({"protocol": "flankr.companion", "version": 1, "client": "companion"});
    let (_, bytes) = FLANKR
        .encode(&Request::new(Id::Number(1), "hello", params))
        .unwrap();
    assert_eq!(bytes, fixture("request"));
    assert!(matches!(round_trip("request"), Incoming::Request(r) if r.method == "hello"));

    let (_, bytes) = FLANKR
        .encode(&Request::new(
            Id::String("a1".into()),
            "agents.list",
            json!({}),
        ))
        .unwrap();
    assert_eq!(bytes, fixture("request_string_id"));
    round_trip("request_string_id");

    let (_, bytes) = FLANKR
        .encode(&Request::new(Id::Number(2), "ping", ()))
        .unwrap();
    assert_eq!(bytes, fixture("request_no_params"));
    round_trip("request_no_params");
}

#[test]
fn a_notification_built_here_is_flankrs_bytes() {
    let (_, bytes) = FLANKR
        .encode(&Notification::new(
            "confirm.resolved",
            json!({"id": "c-7", "approved": true}),
        ))
        .unwrap();
    assert_eq!(bytes, fixture("notification"));
    assert!(matches!(
        round_trip("notification"),
        Incoming::Notification(_)
    ));
}

#[test]
fn a_response_built_here_is_flankrs_bytes() {
    let result = json!({
        "server": "flankr",
        "server_version": "0.12.1",
        "protocol_version": 1,
        "vocabulary": []
    });
    let (_, bytes) = FLANKR.encode(&Response::ok(Id::Number(1), result)).unwrap();
    assert_eq!(bytes, fixture("response"));
    assert!(matches!(round_trip("response"), Incoming::Response(r) if r.error.is_none()));
}

#[test]
fn errors_built_here_are_flankrs_bytes() {
    let (_, bytes) = FLANKR
        .encode(&Response::err(
            Some(Id::Number(3)),
            ErrorObject::new(codes::METHOD_NOT_FOUND, "method not found: nope"),
        ))
        .unwrap();
    assert_eq!(bytes, fixture("error"));
    round_trip("error");

    let mut error = ErrorObject::new(codes::INVALID_PARAMS, "bad params");
    error.data = Some(json!({"field": "version"}));
    let (_, bytes) = FLANKR.encode(&Response::err(None, error)).unwrap();
    assert_eq!(bytes, fixture("error_with_data"));
    assert!(
        matches!(round_trip("error_with_data"), Incoming::Response(r) if r.id.is_none() && r.error.is_some())
    );
}

#[test]
fn the_number_is_the_apps_and_others_are_refused() {
    let rpc = JsonRpc::on(9);
    assert_eq!(rpc.protocol(), 9);
    let (protocol, bytes) = rpc.encode(&Notification::new("x", ())).unwrap();
    assert_eq!(protocol, 9);
    assert!(rpc.decode(9, &bytes).is_ok());
    let err = rpc.decode(0, &bytes).unwrap_err();
    assert!(err.to_string().contains("protocol 0"), "{err}");
    assert!(rpc.decode(9, b"{").is_err());
}
