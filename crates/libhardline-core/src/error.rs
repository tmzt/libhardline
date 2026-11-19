//! Why a link operation failed, and why a link closed.

use std::fmt;

use libhardline_proto::{
    FrameError, MAX_FIRST_MESSAGE, MAX_MESSAGE, MAX_PROTOCOL, PairMessageError, WireError,
};

use crate::vault::VaultError;

/// Why a link operation failed. A [`Connection`](crate::Connection) that
/// fails closes and reports the error in
/// [`Event::Closed`](crate::Event::Closed); the methods that return one
/// directly ([`send`](crate::Connection::send) and the constructors)
/// leave the connection as it was.
#[derive(Debug)]
#[non_exhaustive]
pub enum LinkError {
    /// The underlying stream failed (adapters only: the core does no
    /// I/O).
    Io(std::io::Error),
    /// The peer closed the connection, or it was already closed.
    Closed,
    /// The Noise handshake or a decryption failed (for example, a client
    /// that has the wrong server key, or a key store that is locked).
    Noise(NoiseError),
    /// The client's first byte was not a known mode.
    UnknownMode(u8),
    /// The client's static key was not authorized. The server sent nothing
    /// back.
    Unauthorized,
    /// A message is larger than [`MAX_MESSAGE`] (sending, which leaves the
    /// connection open), or was reassembled past it (receiving, which
    /// closes it).
    MessageTooLarge,
    /// A first message longer than [`MAX_FIRST_MESSAGE`].
    FirstMessageTooLarge,
    /// A frame's plaintext was empty or its flag byte was refused: a
    /// reserved flag bit set, the reserved protocol 15, or a protocol that
    /// changed mid-message.
    BadFrame,
    /// A pairing message could not be read or written.
    Pairing(PairMessageError),
    /// A protocol number above [`MAX_PROTOCOL`] (14) given to
    /// [`send`](crate::Connection::send): 15 and up are reserved for a
    /// later version of the link.
    Protocol(u16),
    /// [`send`](crate::Connection::send) before the handshake finished.
    NotReady,
    /// The local key could not be read from its vault.
    Vault(VaultError),
    /// A pairing request to a link with no offer (a version 2 pairing
    /// string), or from a client with no device name.
    CannotPair,
}

/// A Noise failure, kept opaque so `snow`'s types are not part of this
/// crate's API.
#[derive(Debug)]
pub struct NoiseError(snow::Error);

impl fmt::Display for NoiseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl std::error::Error for NoiseError {}

impl fmt::Display for LinkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LinkError::Io(e) => write!(f, "link i/o: {e}"),
            LinkError::Closed => f.write_str("link closed"),
            LinkError::Noise(e) => write!(f, "noise: {e}"),
            LinkError::UnknownMode(m) => write!(f, "unknown link mode byte 0x{m:02x}"),
            LinkError::Unauthorized => f.write_str("client key not authorized"),
            LinkError::MessageTooLarge => {
                write!(f, "message larger than {MAX_MESSAGE} bytes")
            }
            LinkError::FirstMessageTooLarge => {
                write!(f, "first message larger than {MAX_FIRST_MESSAGE} bytes")
            }
            LinkError::BadFrame => f.write_str("malformed link frame"),
            LinkError::Pairing(e) => e.fmt(f),
            LinkError::Protocol(p) => {
                write!(f, "protocol number {p} is above {MAX_PROTOCOL}")
            }
            LinkError::NotReady => f.write_str("the link handshake has not finished"),
            LinkError::Vault(e) => e.fmt(f),
            LinkError::CannotPair => {
                f.write_str("no offer in the pairing link, or no device name to pair with")
            }
        }
    }
}

impl std::error::Error for LinkError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            LinkError::Io(e) => Some(e),
            LinkError::Noise(e) => Some(e),
            LinkError::Pairing(e) => Some(e),
            LinkError::Vault(e) => Some(e),
            _ => None,
        }
    }
}

impl From<std::io::Error> for LinkError {
    fn from(e: std::io::Error) -> Self {
        if e.kind() == std::io::ErrorKind::UnexpectedEof {
            LinkError::Closed
        } else {
            LinkError::Io(e)
        }
    }
}

impl From<PairMessageError> for LinkError {
    fn from(e: PairMessageError) -> Self {
        LinkError::Pairing(e)
    }
}

/// A pairing message's bytes that did not read.
impl From<WireError> for LinkError {
    fn from(e: WireError) -> Self {
        LinkError::Pairing(e.into())
    }
}

/// Every refused frame is [`LinkError::BadFrame`], as before the frame
/// layout had its own error.
impl From<FrameError> for LinkError {
    fn from(_: FrameError) -> Self {
        LinkError::BadFrame
    }
}

impl From<VaultError> for LinkError {
    fn from(e: VaultError) -> Self {
        LinkError::Vault(e)
    }
}

impl From<snow::Error> for LinkError {
    fn from(e: snow::Error) -> Self {
        LinkError::Noise(NoiseError(e))
    }
}

/// Why a [`Connection`](crate::Connection), a
/// [`PairRequest`](crate::PairRequest) or a
/// [`PairSession`](crate::PairSession) closed. Once it is reported the
/// owner shuts the transport down.
#[derive(Debug)]
#[non_exhaustive]
pub enum CloseReason {
    /// The owner closed it with `close`.
    Local,
    /// The exchange ended as it should: a pairing request's result was
    /// read or sent, or its refusal was.
    Done,
    /// The peer closed the transport (`handle_eof`).
    PeerClosed,
    /// A client tried every address of its plan and none took the
    /// connection; `last` is why the last one failed, if it got as far as
    /// the handshake.
    Unreachable {
        /// Why the last address failed.
        last: Option<Box<CloseReason>>,
    },
    /// The link failed.
    Error(LinkError),
}

impl fmt::Display for CloseReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CloseReason::Local => f.write_str("closed"),
            CloseReason::Done => f.write_str("done"),
            CloseReason::PeerClosed => f.write_str("the peer closed the link"),
            CloseReason::Unreachable { last: None } => f.write_str("no address answered"),
            CloseReason::Unreachable { last: Some(last) } => {
                write!(f, "no address answered (last: {last})")
            }
            CloseReason::Error(e) => e.fmt(f),
        }
    }
}
