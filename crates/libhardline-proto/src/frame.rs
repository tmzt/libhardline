//! Frames and the flag byte.
//!
//! Every Noise message, handshake or transport, travels as a frame: a
//! 2-byte big-endian length, then the message, at most
//! [`MAX_FRAME`](crate::MAX_FRAME) bytes. After the handshake each
//! message's plaintext is a [`Frame`]: a flag byte, then a chunk of one
//! app message of at most [`MAX_CHUNK`](crate::MAX_CHUNK) bytes.
//!
//! The flag byte is two nibbles. The low nibble's bit 0 is *more* (0: this
//! is the message's last chunk; 1: more follow); bits 1-3 are reserved and
//! must be zero. The high nibble is the message's protocol number, 0 to
//! [`MAX_PROTOCOL`] (14), chosen by the app; 15 is reserved for an
//! extended number in a later version of the link and is refused here.
//! So `0x00`/`0x01` are protocol 0, last and more, and `0x10`/`0x11`
//! protocol 1.

use std::fmt;

use crate::MAX_CHUNK;
use crate::wire::{Field, Layout};

/// The flag byte's *more* bit.
pub const FLAG_MORE: u8 = 0x01;
/// The flag byte's reserved bits, which must be zero.
pub const FLAG_RESERVED: u8 = 0x0E;
/// The largest protocol number a flag byte carries. 15, the nibble's
/// last value, is reserved.
pub const MAX_PROTOCOL: u8 = 14;

/// Why a frame or flag byte was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum FrameError {
    /// A frame's plaintext with no flag byte.
    Empty,
    /// A flag byte with a reserved bit set.
    ReservedBits,
    /// A protocol number above [`MAX_PROTOCOL`].
    Protocol(u8),
    /// A chunk longer than [`MAX_CHUNK`](crate::MAX_CHUNK), or a frame
    /// body longer than [`MAX_FRAME`](crate::MAX_FRAME).
    TooLarge,
}

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FrameError::Empty => f.write_str("empty frame"),
            FrameError::ReservedBits => f.write_str("a reserved flag bit is set"),
            FrameError::Protocol(p) => write!(f, "protocol number {p} is out of range"),
            FrameError::TooLarge => f.write_str("frame too large"),
        }
    }
}

impl std::error::Error for FrameError {}

/// One frame's plaintext after the handshake: the flag byte's fields and
/// the chunk it carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Frame<'a> {
    /// The app's protocol number, 0 to [`MAX_PROTOCOL`].
    pub protocol: u8,
    /// Whether more chunks of this message follow.
    pub more: bool,
    /// This frame's part of the message.
    pub chunk: &'a [u8],
}

impl<'a> Frame<'a> {
    /// The flag byte for `protocol` and `more`: the protocol in the high
    /// nibble, `more` in bit 0, the reserved bits zero. A protocol above
    /// [`MAX_PROTOCOL`] is [`FrameError::Protocol`].
    pub fn flag(protocol: u8, more: bool) -> Result<u8, FrameError> {
        if protocol > MAX_PROTOCOL {
            return Err(FrameError::Protocol(protocol));
        }
        Ok(protocol << 4 | if more { FLAG_MORE } else { 0 })
    }

    /// The protocol and *more* bit of a flag byte. A reserved bit set is
    /// [`FrameError::ReservedBits`]; the reserved protocol 15 is
    /// [`FrameError::Protocol`].
    pub fn read_flag(flag: u8) -> Result<(u8, bool), FrameError> {
        if flag & FLAG_RESERVED != 0 {
            return Err(FrameError::ReservedBits);
        }
        let protocol = flag >> 4;
        if protocol > MAX_PROTOCOL {
            return Err(FrameError::Protocol(protocol));
        }
        Ok((protocol, flag & FLAG_MORE != 0))
    }

    /// The plaintext: the flag byte, then the chunk.
    pub fn encode(&self) -> Result<Vec<u8>, FrameError> {
        if self.chunk.len() > MAX_CHUNK {
            return Err(FrameError::TooLarge);
        }
        let mut out = Vec::with_capacity(1 + self.chunk.len());
        out.push(Frame::flag(self.protocol, self.more)?);
        out.extend_from_slice(self.chunk);
        Ok(out)
    }

    /// Reads a plaintext: the flag byte, then the chunk.
    pub fn decode(plain: &'a [u8]) -> Result<Frame<'a>, FrameError> {
        let (&flag, chunk) = plain.split_first().ok_or(FrameError::Empty)?;
        let (protocol, more) = Frame::read_flag(flag)?;
        if chunk.len() > MAX_CHUNK {
            return Err(FrameError::TooLarge);
        }
        Ok(Frame {
            protocol,
            more,
            chunk,
        })
    }

    /// The 2-byte big-endian length before a frame body of `len` bytes;
    /// over [`MAX_FRAME`](crate::MAX_FRAME) is [`FrameError::TooLarge`].
    pub fn length_prefix(len: usize) -> Result<[u8; 2], FrameError> {
        u16::try_from(len)
            .map(u16::to_be_bytes)
            .map_err(|_| FrameError::TooLarge)
    }
}

/// The frame around every Noise message.
pub(crate) const LENGTH_LAYOUT: Layout = Layout {
    name: "Frame (on the stream)",
    doc: "Every Noise message, handshake or transport, on the stream. The client's very first \
          byte, before its first frame, is the mode: 0x02 to reconnect (IK), 0x03 for a pairing \
          request (NK).",
    fields: &[
        Field {
            name: "length",
            kind: "u16",
            bytes: "2",
            meaning: "The Noise message's length, at most 65535.",
        },
        Field {
            name: "message",
            kind: "rest",
            bytes: "length",
            meaning: "The Noise message.",
        },
    ],
};

/// A transport message's plaintext.
pub(crate) const FRAME_LAYOUT: Layout = Layout {
    name: "Frame (plaintext)",
    doc: "A transport message's plaintext after the handshake: one chunk of an app message. \
          A message is its frames' chunks in order, up to the first whose more bit is 0, at most \
          1 MiB; every frame of one message carries the same protocol number.",
    fields: &[
        Field {
            name: "flag",
            kind: "u8",
            bytes: "1",
            meaning: "The flag byte, below.",
        },
        Field {
            name: "chunk",
            kind: "rest",
            bytes: "the rest",
            meaning: "At most 65518 bytes of the message.",
        },
    ],
};

/// The flag byte's bits.
pub(crate) const FLAG_LAYOUT: Layout = Layout {
    name: "Flag byte",
    doc: "The bits of a frame's flag byte, low to high.",
    fields: &[
        Field {
            name: "more",
            kind: "bit 0",
            bytes: "1 bit",
            meaning: "0: the message's last chunk; 1: more follow.",
        },
        Field {
            name: "reserved",
            kind: "bits 1-3",
            bytes: "3 bits",
            meaning: "Zero; a frame with any set is refused.",
        },
        Field {
            name: "protocol",
            kind: "bits 4-7",
            bytes: "4 bits",
            meaning: "The app's protocol number, 0 to 14. 15 is reserved for an extended number \
                      and refused.",
        },
    ],
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_protocol_and_more_bit_round_trips() {
        for protocol in 0..=MAX_PROTOCOL {
            for more in [false, true] {
                let flag = Frame::flag(protocol, more).unwrap();
                assert_eq!(flag >> 4, protocol);
                assert_eq!(flag & FLAG_RESERVED, 0);
                assert_eq!(Frame::read_flag(flag), Ok((protocol, more)));
            }
        }
        assert_eq!(Frame::flag(0, false), Ok(0x00));
        assert_eq!(Frame::flag(0, true), Ok(0x01));
        assert_eq!(Frame::flag(2, true), Ok(0x21));
        assert_eq!(Frame::flag(14, false), Ok(0xE0));
    }

    #[test]
    fn protocol_15_and_up_is_refused() {
        for protocol in 15..=255u8 {
            assert_eq!(
                Frame::flag(protocol, false),
                Err(FrameError::Protocol(protocol))
            );
        }
        assert_eq!(Frame::read_flag(0xF0), Err(FrameError::Protocol(15)));
        assert_eq!(Frame::read_flag(0xF1), Err(FrameError::Protocol(15)));
    }

    #[test]
    fn reserved_bits_are_refused() {
        for flag in 0..=255u8 {
            let r = Frame::read_flag(flag);
            if flag & FLAG_RESERVED != 0 {
                assert_eq!(r, Err(FrameError::ReservedBits), "{flag:#04x}");
            } else if flag >> 4 == 15 {
                assert_eq!(r, Err(FrameError::Protocol(15)), "{flag:#04x}");
            } else {
                assert_eq!(r, Ok((flag >> 4, flag & 1 == 1)), "{flag:#04x}");
            }
        }
    }

    #[test]
    fn frames_round_trip_and_refuse_bad_plaintext() {
        let f = Frame {
            protocol: 1,
            more: true,
            chunk: b"abc",
        };
        let plain = f.encode().unwrap();
        assert_eq!(plain, [0x11, b'a', b'b', b'c']);
        assert_eq!(Frame::decode(&plain), Ok(f));
        assert_eq!(Frame::decode(&[]), Err(FrameError::Empty));
        assert_eq!(Frame::decode(&[0x02]), Err(FrameError::ReservedBits));
        let big = vec![0u8; MAX_CHUNK + 1];
        let f = Frame {
            protocol: 0,
            more: false,
            chunk: &big,
        };
        assert_eq!(f.encode(), Err(FrameError::TooLarge));
        assert!(
            Frame::decode(&[&[0u8][..], &big[..MAX_CHUNK]].concat())
                .unwrap()
                .chunk
                .len()
                == MAX_CHUNK
        );
    }

    #[test]
    fn the_length_prefix_is_big_endian_and_bounded() {
        assert_eq!(Frame::length_prefix(0x1234), Ok([0x12, 0x34]));
        assert_eq!(Frame::length_prefix(65535), Ok([0xFF, 0xFF]));
        assert_eq!(Frame::length_prefix(65536), Err(FrameError::TooLarge));
    }
}
