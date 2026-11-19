//! The pairing request's messages.
//!
//! A device that has a server's pairing link (its static key and the
//! run's offer) makes a new static key `D` and connects with
//! [`PAIR_PATTERN`](crate::PAIR_PATTERN), opening with the mode byte
//! [`MODE_PAIR`](crate::MODE_PAIR):
//!
//! 1. `-> e, es` carries a [`PairRequest`]: `D`'s public key, the device's
//!    name and the offer.
//! 2. `<- e, ee` carries a [`PairAck`]: accepted (with the seconds left on
//!    the offer), or refused with a [`PairRefusal`].
//! 3. After an accepted ack both sides show the six
//!    [`pairing_words`](crate::pairing_words); the server sends one
//!    [`PairResult`] as one message of protocol 0 when the owner has
//!    answered.
//!
//! Each message starts with [`PAIR_MESSAGE_VERSION`].

use std::fmt;

use crate::wire::WireError;
use crate::{DeviceCode, KEY_LEN, OFFER_LEN};

/// The first byte of every pairing message.
pub const PAIR_MESSAGE_VERSION: u8 = 1;

const ACK_ACCEPTED: u8 = 0x00;
const ACK_REFUSED: u8 = 0x01;

crate::wire! {
    /// A pairing request's bytes: the first handshake message's payload.
    pub struct PairRequestV1 {
        /// `PAIR_MESSAGE_VERSION`, 1.
        version: u8,
        /// The device's new static X25519 public key, `D`.
        device_key: [u8; 32],
        /// The device's name: 1 to 32 bytes of ASCII letters, digits, `-`,
        /// `_` or `.`.
        name: bytes<len u8>,
        /// The offer from the pairing link.
        offer: [u8; 16],
    }
}

crate::wire! {
    /// An accepted pairing ack's bytes: the second handshake message's
    /// payload.
    pub struct PairAckAcceptedV1 {
        /// `PAIR_MESSAGE_VERSION`, 1.
        version: u8,
        /// 0: accepted.
        status: u8,
        /// The seconds left on the offer.
        expires_in_secs: u16,
    }
}

crate::wire! {
    /// A refused pairing ack's bytes: the second handshake message's
    /// payload.
    pub struct PairAckRefusedV1 {
        /// `PAIR_MESSAGE_VERSION`, 1.
        version: u8,
        /// 1: refused.
        status: u8,
        /// Why: 1 wrong offer, 2 expired, 3 busy, 4 malformed.
        reason: u8,
    }
}

crate::wire! {
    /// A pairing result's bytes: one message on the open session.
    pub struct PairResultV1 {
        /// `PAIR_MESSAGE_VERSION`, 1.
        version: u8,
        /// 0 added, 1 refused, 2 expired.
        result: u8,
    }
}

/// What the device asks the server in the first handshake message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairRequest {
    /// The device's new static X25519 public key, `D`.
    pub device_key: [u8; KEY_LEN],
    /// The device's name, as [`DeviceCode::valid_name`] allows.
    pub name: String,
    /// The offer from the link the device was given.
    pub offer: [u8; OFFER_LEN],
}

/// The server's answer to a [`PairRequest`], in the second handshake
/// message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairAck {
    /// The request is held; both sides now show the pairing words. The
    /// offer has this many seconds left; the owner's answer must come
    /// within them.
    Accepted {
        /// The seconds left on the offer.
        expires_in_secs: u16,
    },
    /// The request was refused at once and does not count as the run's
    /// attempt; the server closes the connection.
    Refused(PairRefusal),
}

/// Why the server refused a [`PairRequest`] at once.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PairRefusal {
    /// The offer is not the current pairing run's (or no run is open).
    WrongOffer,
    /// The run's offer has expired.
    Expired,
    /// The run already holds a request.
    Busy,
    /// The request could not be read (a bad name, a short message).
    Malformed,
}

impl PairRefusal {
    /// The reason's byte in an ack.
    pub fn code(self) -> u8 {
        match self {
            PairRefusal::WrongOffer => 1,
            PairRefusal::Expired => 2,
            PairRefusal::Busy => 3,
            PairRefusal::Malformed => 4,
        }
    }

    /// The reason a byte names.
    pub fn from_code(code: u8) -> Option<PairRefusal> {
        match code {
            1 => Some(PairRefusal::WrongOffer),
            2 => Some(PairRefusal::Expired),
            3 => Some(PairRefusal::Busy),
            4 => Some(PairRefusal::Malformed),
            _ => None,
        }
    }
}

/// How an accepted request ended, sent by the server once over the open
/// session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PairResult {
    /// The owner accepted: `D` is authorized. The device stores the
    /// remote and reconnects.
    Added,
    /// The owner refused: nothing was added.
    Refused,
    /// The offer expired before the owner accepted: nothing was added.
    Expired,
}

/// Why a pairing message could not be read or written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PairMessageError {
    /// Truncated, or with trailing bytes.
    Malformed,
    /// A first byte other than [`PAIR_MESSAGE_VERSION`].
    UnknownVersion(u8),
    /// An ack, refusal reason or result byte this crate does not know.
    UnknownCode(u8),
    /// A device name that [`DeviceCode::valid_name`] refuses.
    BadName,
}

impl fmt::Display for PairMessageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PairMessageError::Malformed => f.write_str("malformed pairing message"),
            PairMessageError::UnknownVersion(v) => {
                write!(f, "pairing message of unknown version {v}")
            }
            PairMessageError::UnknownCode(c) => write!(f, "pairing message with unknown code {c}"),
            PairMessageError::BadName => {
                f.write_str("the device name is not 1 to 32 ASCII letters, digits, '-', '_' or '.'")
            }
        }
    }
}

impl std::error::Error for PairMessageError {}

impl From<WireError> for PairMessageError {
    fn from(_: WireError) -> Self {
        PairMessageError::Malformed
    }
}

/// [`PairMessageError::UnknownVersion`] if `bytes` starts with a byte other
/// than [`PAIR_MESSAGE_VERSION`]; a message is versioned before it is read.
fn check_version(bytes: &[u8]) -> Result<(), PairMessageError> {
    match bytes.first() {
        Some(&v) if v != PAIR_MESSAGE_VERSION => Err(PairMessageError::UnknownVersion(v)),
        _ => Ok(()),
    }
}

impl PairRequest {
    /// The message's bytes. A name [`DeviceCode::valid_name`] refuses is
    /// [`PairMessageError::BadName`].
    pub fn to_bytes(&self) -> Result<Vec<u8>, PairMessageError> {
        if !DeviceCode::valid_name(&self.name) {
            return Err(PairMessageError::BadName);
        }
        Ok(PairRequestV1 {
            version: PAIR_MESSAGE_VERSION,
            device_key: self.device_key,
            name: self.name.as_bytes().to_vec(),
            offer: self.offer,
        }
        .to_bytes()?)
    }

    /// Reads a request message.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, PairMessageError> {
        check_version(bytes)?;
        let m = PairRequestV1::from_bytes(bytes)?;
        let name = String::from_utf8(m.name).map_err(|_| PairMessageError::BadName)?;
        if !DeviceCode::valid_name(&name) {
            return Err(PairMessageError::BadName);
        }
        Ok(PairRequest {
            device_key: m.device_key,
            name,
            offer: m.offer,
        })
    }
}

impl PairAck {
    /// The message's bytes.
    pub fn to_bytes(self) -> Vec<u8> {
        let bytes = match self {
            PairAck::Accepted { expires_in_secs } => PairAckAcceptedV1 {
                version: PAIR_MESSAGE_VERSION,
                status: ACK_ACCEPTED,
                expires_in_secs,
            }
            .to_bytes(),
            PairAck::Refused(reason) => PairAckRefusedV1 {
                version: PAIR_MESSAGE_VERSION,
                status: ACK_REFUSED,
                reason: reason.code(),
            }
            .to_bytes(),
        };
        // Fixed-size fields only: writing cannot fail.
        bytes.unwrap_or_default()
    }

    /// Reads an ack message. The status byte chooses the layout: 0
    /// accepted, 1 refused; any other is [`PairMessageError::UnknownCode`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, PairMessageError> {
        check_version(bytes)?;
        match bytes.get(1) {
            Some(&ACK_ACCEPTED) => Ok(PairAck::Accepted {
                expires_in_secs: PairAckAcceptedV1::from_bytes(bytes)?.expires_in_secs,
            }),
            Some(&ACK_REFUSED) => {
                let code = PairAckRefusedV1::from_bytes(bytes)?.reason;
                PairRefusal::from_code(code)
                    .map(PairAck::Refused)
                    .ok_or(PairMessageError::UnknownCode(code))
            }
            Some(&code) => Err(PairMessageError::UnknownCode(code)),
            None => Err(PairMessageError::Malformed),
        }
    }
}

impl PairResult {
    /// The result's byte.
    pub fn code(self) -> u8 {
        match self {
            PairResult::Added => 0,
            PairResult::Refused => 1,
            PairResult::Expired => 2,
        }
    }

    /// The result a byte names.
    pub fn from_code(code: u8) -> Option<PairResult> {
        match code {
            0 => Some(PairResult::Added),
            1 => Some(PairResult::Refused),
            2 => Some(PairResult::Expired),
            _ => None,
        }
    }

    /// The message's bytes.
    pub fn to_bytes(self) -> Vec<u8> {
        vec![PAIR_MESSAGE_VERSION, self.code()]
    }

    /// Reads a result message.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, PairMessageError> {
        check_version(bytes)?;
        let code = PairResultV1::from_bytes(bytes)?.result;
        PairResult::from_code(code).ok_or(PairMessageError::UnknownCode(code))
    }
}
