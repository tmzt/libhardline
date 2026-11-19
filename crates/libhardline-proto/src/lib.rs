//! libhardline's wire format: frames and their flag byte, the pairing
//! string and URL, device codes, the pairing messages, words and
//! fingerprints, and [`Profile`], the names an app puts on the wire.
//!
//! This crate does no I/O and holds no keys: it only reads and writes
//! bytes. Every function that reads or writes a wire name takes a
//! [`Profile`]. Fixed-layout messages are declared with the [`wire!`]
//! macro, which gives each one `encode`, `decode` and a [`LAYOUT`]
//! table; [`LAYOUTS`] lists them all, and `docs/WIRE.md` in this crate is
//! rendered from it.
//!
//! [`LAYOUT`]: wire::Layout

pub mod wire;

mod frame;
mod identity;
mod pair_message;
mod pairing;
mod profile;
mod words;

pub use frame::{FLAG_MORE, FLAG_RESERVED, Frame, FrameError, MAX_PROTOCOL};
pub use identity::{REMOTE_ID_LEN, fingerprint, fingerprint_text, remote_id};
pub use pair_message::{
    PAIR_MESSAGE_VERSION, PairAck, PairAckAcceptedV1, PairAckRefusedV1, PairMessageError,
    PairRefusal, PairRequest, PairRequestV1, PairResult, PairResultV1,
};
pub use pairing::{
    DEVICE_CODE_VERSION, DEVICE_NAME_MAX, DeviceCode, DeviceCodeV1, OFFER_LEN, PAIRING_URL_PATH,
    PAIRING_VERSION, PAIRING_VERSION_NO_OFFER, PairingPayload, PairingStringError,
};
pub use profile::{Profile, ProfileBuilder, ProfileError, SCHEME_MAX};
pub use wire::{Reader, Version, WireError, Writer};
pub use words::{
    WORD_COUNT, fingerprint_words, fingerprint_words_text, pairing_words, pairing_words_text,
};

/// An X25519 public or private key, in bytes.
pub const KEY_LEN: usize = 32;
/// The AEAD tag on every Noise transport message, in bytes.
pub const TAG_LEN: usize = 16;

/// The reconnecting handshake.
pub const RECONNECT_PATTERN: &str = "Noise_IK_25519_ChaChaPoly_BLAKE2s";
/// The pairing request's handshake.
pub const PAIR_PATTERN: &str = "Noise_NK_25519_ChaChaPoly_BLAKE2s";
/// The client's first byte for a reconnect, [`RECONNECT_PATTERN`].
pub const MODE_RECONNECT: u8 = 0x02;
/// The client's first byte for a pairing request, [`PAIR_PATTERN`].
pub const MODE_PAIR: u8 = 0x03;

/// The largest Noise message, and so the largest frame body.
pub const MAX_FRAME: usize = 65535;
/// The largest chunk of a message in one frame: the frame less the AEAD
/// tag and the flag byte.
pub const MAX_CHUNK: usize = MAX_FRAME - TAG_LEN - 1;
/// The largest message, reassembled.
pub const MAX_MESSAGE: usize = 1 << 20;
/// The largest first message carried inside a handshake: the frame less
/// the largest handshake overhead (`IK`'s first message: ephemeral key,
/// encrypted static key and the payload's tag).
pub const MAX_FIRST_MESSAGE: usize = MAX_FRAME - (KEY_LEN + KEY_LEN + TAG_LEN + TAG_LEN);

/// Every message's layout, in the order `docs/WIRE.md` lists them.
pub const LAYOUTS: &[wire::Layout] = &[
    frame::LENGTH_LAYOUT,
    frame::FRAME_LAYOUT,
    frame::FLAG_LAYOUT,
    pairing::PAIRING_PAYLOAD_LAYOUT,
    DeviceCodeV1::LAYOUT,
    PairRequestV1::LAYOUT,
    PairAckAcceptedV1::LAYOUT,
    PairAckRefusedV1::LAYOUT,
    PairResultV1::LAYOUT,
];
