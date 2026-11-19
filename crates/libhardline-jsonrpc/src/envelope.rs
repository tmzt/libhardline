//! JSON-RPC 2.0 messages: requests, notifications, responses and errors,
//! serialised with serde_json exactly as flankr's envelope did.

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// The `jsonrpc` member: always `"2.0"`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct V2;

impl Serialize for V2 {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str("2.0")
    }
}

impl<'de> Deserialize<'de> for V2 {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let v = String::deserialize(d)?;
        if v == "2.0" {
            Ok(V2)
        } else {
            Err(serde::de::Error::custom(format!(
                "unsupported jsonrpc version {v:?}"
            )))
        }
    }
}

/// A request id: a string or an integer, echoed back as it came.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Id {
    /// An integer id.
    Number(i64),
    /// A string id.
    String(String),
}

/// A call that wants a [`Response`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Request {
    /// Always `"2.0"`.
    pub jsonrpc: V2,
    /// Echoed back in the response.
    pub id: Id,
    /// The method called.
    pub method: String,
    /// The parameters; `null` is left out.
    #[serde(default, skip_serializing_if = "Value::is_null")]
    pub params: Value,
}

impl Request {
    /// A request; `params` that do not serialise become `null`.
    pub fn new(id: Id, method: &str, params: impl Serialize) -> Self {
        Request {
            jsonrpc: V2,
            id,
            method: method.to_string(),
            params: serde_json::to_value(params).unwrap_or(Value::Null),
        }
    }
}

/// A call that wants no response.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Notification {
    /// Always `"2.0"`.
    pub jsonrpc: V2,
    /// The method called.
    pub method: String,
    /// The parameters; `null` is left out.
    #[serde(default, skip_serializing_if = "Value::is_null")]
    pub params: Value,
}

impl Notification {
    /// A notification; `params` that do not serialise become `null`.
    pub fn new(method: &str, params: impl Serialize) -> Self {
        Notification {
            jsonrpc: V2,
            method: method.to_string(),
            params: serde_json::to_value(params).unwrap_or(Value::Null),
        }
    }
}

/// The answer to a [`Request`]: a result or an error.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Response {
    /// Always `"2.0"`.
    pub jsonrpc: V2,
    /// `null` only when the request's id could not be read.
    pub id: Option<Id>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// The result, on success.
    pub result: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// The error, on failure.
    pub error: Option<ErrorObject>,
}

impl Response {
    /// A success; a `result` that does not serialise becomes `null`.
    pub fn ok(id: Id, result: impl Serialize) -> Self {
        Response {
            jsonrpc: V2,
            id: Some(id),
            result: Some(serde_json::to_value(result).unwrap_or(Value::Null)),
            error: None,
        }
    }

    /// A failure.
    pub fn err(id: Option<Id>, error: ErrorObject) -> Self {
        Response {
            jsonrpc: V2,
            id,
            result: None,
            error: Some(error),
        }
    }
}

/// A response's `error` member.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ErrorObject {
    /// The code; see [`codes`](crate::codes) for the reserved ones.
    pub code: i64,
    /// A short description.
    pub message: String,
    /// More, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

impl ErrorObject {
    /// An error with no `data`.
    pub fn new(code: i64, message: impl Into<String>) -> Self {
        ErrorObject {
            code,
            message: message.into(),
            data: None,
        }
    }
}

/// Anything that can arrive on a connection. A request has an `id` and a
/// `method`, a notification only a `method`, a response an `id` and a
/// `result` or `error`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Incoming {
    /// A request.
    Request(Request),
    /// A notification.
    Notification(Notification),
    /// A response.
    Response(Response),
}

/// The error codes JSON-RPC 2.0 reserves. An app's own codes are its own.
pub mod codes {
    /// The bytes are not JSON.
    pub const PARSE_ERROR: i64 = -32700;
    /// The JSON is not a request.
    pub const INVALID_REQUEST: i64 = -32600;
    /// No such method.
    pub const METHOD_NOT_FOUND: i64 = -32601;
    /// The method's parameters are wrong.
    pub const INVALID_PARAMS: i64 = -32602;
    /// The server failed.
    pub const INTERNAL_ERROR: i64 = -32603;

    /// Every code above.
    pub const ALL: [i64; 5] = [
        PARSE_ERROR,
        INVALID_REQUEST,
        METHOD_NOT_FOUND,
        INVALID_PARAMS,
        INTERNAL_ERROR,
    ];
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn requests_round_trip_with_either_kind_of_id() {
        for id in [Id::Number(7), Id::String("a1".to_string())] {
            let req = Request::new(id.clone(), "items.list", json!({}));
            let text = serde_json::to_string(&req).unwrap();
            let back: Request = serde_json::from_str(&text).unwrap();
            assert_eq!(back, req);
            assert_eq!(back.id, id);
        }
    }

    #[test]
    fn the_version_must_be_2_0() {
        let bad = r#"{"jsonrpc":"1.0","id":1,"method":"ping"}"#;
        assert!(serde_json::from_str::<Request>(bad).is_err());
    }

    #[test]
    fn incoming_tells_requests_notifications_and_responses_apart() {
        let req: Incoming =
            serde_json::from_str(r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#).unwrap();
        assert!(matches!(req, Incoming::Request(_)));
        let note: Incoming =
            serde_json::from_str(r#"{"jsonrpc":"2.0","method":"job.done","params":{}}"#).unwrap();
        assert!(matches!(note, Incoming::Notification(_)));
        let resp: Incoming =
            serde_json::from_str(r#"{"jsonrpc":"2.0","id":"x","result":{}}"#).unwrap();
        assert!(matches!(resp, Incoming::Response(_)));
    }

    #[test]
    fn responses_carry_a_result_or_an_error() {
        let ok = serde_json::to_value(Response::ok(Id::Number(1), json!({"x": 1}))).unwrap();
        assert_eq!(ok, json!({"jsonrpc": "2.0", "id": 1, "result": {"x": 1}}));
        let err = serde_json::to_value(Response::err(
            None,
            ErrorObject::new(-32010, "hello required"),
        ))
        .unwrap();
        assert_eq!(
            err,
            json!({"jsonrpc": "2.0", "id": null, "error": {"code": -32010, "message": "hello required"}})
        );
    }

    #[test]
    fn error_codes_are_distinct() {
        let mut seen = std::collections::HashSet::new();
        assert!(codes::ALL.iter().all(|c| seen.insert(*c)));
    }
}
