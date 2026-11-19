//! What the handshakes share: the mode byte, the snow builders, and the
//! frames around every Noise message.
//!
//! The client opens every connection with a mode byte:
//! [`MODE_RECONNECT`] (`0x02`) for [`RECONNECT_PATTERN`] (`IK`: the client
//! knows the server's static key and proves its own), or [`MODE_PAIR`]
//! (`0x03`) for [`PAIR_PATTERN`] (`NK`: a pairing request). Any other
//! byte, `0x01` (a pairing handshake that was removed) included, closes the
//! connection with no reply. The prologue is the profile's
//! [`prologue`](Profile::prologue) followed by the mode byte. Every Noise
//! message is a frame: a 2-byte big-endian length, then the message.

use std::sync::Arc;

use libhardline_proto::{
    Frame, KEY_LEN, MODE_PAIR, MODE_RECONNECT, PAIR_PATTERN, Profile, RECONNECT_PATTERN,
};
use snow::{Builder, HandshakeState};

use crate::connection::Connection;
use crate::error::LinkError;
use crate::keys::{StaticKey, to_key};
use crate::pair::PairSession;
use crate::resolver::KeyResolver;

/// Which handshake a client asked for with its first byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// [`MODE_RECONNECT`]: `IK`, a device the server may know.
    Reconnect,
    /// [`MODE_PAIR`]: `NK`, a pairing request.
    Pair,
}

impl Mode {
    /// The mode a client's first byte names; any other byte is
    /// [`LinkError::UnknownMode`], and the server closes the connection
    /// with no reply.
    pub fn from_byte(byte: u8) -> Result<Mode, LinkError> {
        match byte {
            MODE_RECONNECT => Ok(Mode::Reconnect),
            MODE_PAIR => Ok(Mode::Pair),
            other => Err(LinkError::UnknownMode(other)),
        }
    }

    /// The mode's byte.
    pub fn byte(self) -> u8 {
        match self {
            Mode::Reconnect => MODE_RECONNECT,
            Mode::Pair => MODE_PAIR,
        }
    }
}

/// A connection the server has read the mode byte of: the server side of
/// a link, or of a pairing request.
pub enum Incoming {
    /// An `IK` connection: answer its [`Event::Authorize`](crate::Event::Authorize).
    Link(Connection),
    /// A pairing request. A server with no pairing offer open drops it
    /// unanswered.
    Pair(PairSession),
}

impl Incoming {
    /// The server side for a client whose first byte was `mode`, with the
    /// server's static key `local`. Feed every byte after the mode byte to
    /// the result's `handle_input`. An unknown mode is
    /// [`LinkError::UnknownMode`]: close the transport with no reply.
    pub fn accept(
        profile: &Profile,
        local: impl StaticKey,
        mode: u8,
    ) -> Result<Incoming, LinkError> {
        Ok(match Mode::from_byte(mode)? {
            Mode::Reconnect => Incoming::Link(Connection::server(profile, local)?),
            Mode::Pair => Incoming::Pair(PairSession::new(profile, local)?),
        })
    }
}

/// A builder for `pattern` whose local static key is `local`, through
/// [`KeyResolver`]: snow is given the profile's static marker, not the
/// private key. The marker must outlive the builder, so it is passed in.
pub(crate) fn builder_with_key<'a>(
    pattern: &str,
    local: Arc<dyn StaticKey>,
    marker: &'a [u8],
) -> Result<Builder<'a>, LinkError> {
    let resolver = Box::new(KeyResolver::new(local, marker));
    Ok(Builder::with_resolver(pattern.parse()?, resolver).local_private_key(marker)?)
}

/// The `IK` initiator.
pub(crate) fn ik_initiator(
    profile: &Profile,
    local: Arc<dyn StaticKey>,
    server_key: &[u8; KEY_LEN],
) -> Result<HandshakeState, LinkError> {
    let prologue = profile.prologue_for(MODE_RECONNECT);
    Ok(
        builder_with_key(RECONNECT_PATTERN, local, &profile.static_marker)?
            .remote_public_key(server_key)?
            .prologue(&prologue)?
            .build_initiator()?,
    )
}

/// The `IK` responder.
pub(crate) fn ik_responder(
    profile: &Profile,
    local: Arc<dyn StaticKey>,
) -> Result<HandshakeState, LinkError> {
    let prologue = profile.prologue_for(MODE_RECONNECT);
    Ok(
        builder_with_key(RECONNECT_PATTERN, local, &profile.static_marker)?
            .prologue(&prologue)?
            .build_responder()?,
    )
}

/// The `NK` initiator: the device has no static key in this handshake.
pub(crate) fn nk_initiator(
    profile: &Profile,
    server_key: &[u8; KEY_LEN],
) -> Result<HandshakeState, LinkError> {
    let prologue = profile.prologue_for(MODE_PAIR);
    Ok(Builder::new(PAIR_PATTERN.parse()?)
        .remote_public_key(server_key)?
        .prologue(&prologue)?
        .build_initiator()?)
}

/// The `NK` responder.
pub(crate) fn nk_responder(
    profile: &Profile,
    local: Arc<dyn StaticKey>,
) -> Result<HandshakeState, LinkError> {
    let prologue = profile.prologue_for(MODE_PAIR);
    Ok(
        builder_with_key(PAIR_PATTERN, local, &profile.static_marker)?
            .prologue(&prologue)?
            .build_responder()?,
    )
}

/// The peer's static key, once the handshake has it.
pub(crate) fn remote_static(hs: &HandshakeState) -> Result<[u8; KEY_LEN], LinkError> {
    to_key(hs.get_remote_static().ok_or(snow::Error::State(
        snow::error::StateProblem::MissingKeyMaterial,
    ))?)
}

/// `message` with its 2-byte big-endian length in front.
pub(crate) fn framed(message: &[u8]) -> Result<Vec<u8>, LinkError> {
    let mut out = Vec::with_capacity(2 + message.len());
    out.extend_from_slice(&Frame::length_prefix(message.len())?);
    out.extend_from_slice(message);
    Ok(out)
}

/// Bytes read from the transport, cut into frames.
#[derive(Default)]
pub(crate) struct Frames {
    buf: Vec<u8>,
}

impl Frames {
    pub(crate) fn push(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    /// The next whole frame's body, if one has arrived.
    pub(crate) fn next(&mut self) -> Option<Vec<u8>> {
        let len = usize::from(u16::from_be_bytes([*self.buf.first()?, *self.buf.get(1)?]));
        if self.buf.len() < 2 + len {
            return None;
        }
        let body = self.buf[2..2 + len].to_vec();
        self.buf.drain(..2 + len);
        Some(body)
    }

    /// Puts a frame taken with [`next`](Self::next) back in front.
    pub(crate) fn unread(&mut self, body: Vec<u8>) {
        let mut buf = framed(&body).unwrap_or_default();
        buf.append(&mut self.buf);
        self.buf = buf;
    }

    pub(crate) fn clear(&mut self) {
        self.buf.clear();
    }
}
