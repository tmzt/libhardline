//! JSON-RPC 2.0 types for a libhardline protocol number.
//!
//! The types ([`Request`], [`Notification`], [`Response`], [`ErrorObject`],
//! [`Incoming`], [`Id`]) serialise with serde_json byte for byte as flankr's
//! envelope did. [`JsonRpc`] carries them on the protocol number the app
//! chooses; there is no default number (flankr uses 0). It does no I/O:
//! hand its `(protocol, bytes)` to a link connection, and give it what a
//! connection received.
//!
//! The bytes are serde_json's: object members built from `serde_json::Value`
//! come out in key order unless something in the build turns on
//! serde_json's `preserve_order` feature.

mod envelope;

pub use envelope::{ErrorObject, Id, Incoming, Notification, Request, Response, V2, codes};

use std::fmt;

use serde::Serialize;

/// JSON-RPC on one protocol number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JsonRpc {
    protocol: u16,
}

/// Why received bytes are not a JSON-RPC message for this [`JsonRpc`].
#[derive(Debug)]
pub enum DecodeError {
    /// The message came on another protocol number.
    OtherProtocol {
        /// This [`JsonRpc`]'s number.
        expected: u16,
        /// The message's.
        got: u16,
    },
    /// The bytes are not a JSON-RPC 2.0 message.
    Json(serde_json::Error),
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DecodeError::OtherProtocol { expected, got } => write!(
                f,
                "a message on protocol {got}, not JSON-RPC's protocol {expected}"
            ),
            DecodeError::Json(e) => write!(f, "not a JSON-RPC 2.0 message: {e}"),
        }
    }
}

impl std::error::Error for DecodeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            DecodeError::Json(e) => Some(e),
            DecodeError::OtherProtocol { .. } => None,
        }
    }
}

impl JsonRpc {
    /// JSON-RPC on `protocol`, the number the app gives it on its link.
    pub const fn on(protocol: u16) -> JsonRpc {
        JsonRpc { protocol }
    }

    /// Its protocol number.
    pub const fn protocol(&self) -> u16 {
        self.protocol
    }

    /// Whether a message on `protocol` is for it.
    pub const fn is_mine(&self, protocol: u16) -> bool {
        self.protocol == protocol
    }

    /// `message` as `(protocol, bytes)` to send: `serde_json::to_vec`, as
    /// flankr sends today. Pass a [`Request`], [`Notification`],
    /// [`Response`] or [`Incoming`].
    pub fn encode<T: Serialize + ?Sized>(
        &self,
        message: &T,
    ) -> Result<(u16, Vec<u8>), serde_json::Error> {
        Ok((self.protocol, serde_json::to_vec(message)?))
    }

    /// The message in `bytes`, received on `protocol`.
    pub fn decode(&self, protocol: u16, bytes: &[u8]) -> Result<Incoming, DecodeError> {
        if !self.is_mine(protocol) {
            return Err(DecodeError::OtherProtocol {
                expected: self.protocol,
                got: protocol,
            });
        }
        serde_json::from_slice(bytes).map_err(DecodeError::Json)
    }
}
