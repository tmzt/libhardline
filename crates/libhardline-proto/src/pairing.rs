//! The pairing string and the device code.
//!
//! The pairing string's payload, as bytes: version (1 byte, `3`, or `2`
//! without an offer), the server's public key (32), addresses (1-byte
//! count, then each a 1-byte length and `host:port` in UTF-8), in version
//! 3 the offer (16 bytes), and a checksum: the first 4 bytes of
//! BLAKE2s-256 over every field before it. The text form is the profile's
//! [`pairing_prefix`](Profile::pairing_prefix) followed by the payload in
//! base58 with the Bitcoin alphabet. It holds no secret, so it may be
//! shown, logged or kept freely: the offer only names one pairing run,
//! and the six pairing words bind it.
//!
//! A payload with an offer is written as version 3, one without as version
//! 2; both are read. A decoder older than version 3 refuses a version 3
//! payload as unknown, so a device is updated before its server.
//!
//! The pairing URL is `<scheme>://<host>:<port>/pair#<pairing string>`:
//! the address a phone reaches the server at, and the string. A QR code
//! carries it.
//!
//! The device code is what the device shows for the user to paste into
//! the server's pairing prompt: version (1 byte, `1`), the device's public
//! key (32), its name (1-byte length, then 1 to 32 bytes of ASCII letters,
//! digits, `-`, `_` or `.`), and a checksum: the first 4 bytes of
//! BLAKE2s-256 over the **server's** public key, then every field before
//! it. The text form is the profile's
//! [`device_code_prefix`](Profile::device_code_prefix) and base58. Because
//! the checksum covers the server's key, a code made for another server,
//! or mistyped, fails it.

use std::fmt;

use blake2::{Blake2s256, Digest};

use crate::wire::{Field, Layout, Reader, WireError, Writer};
use crate::{KEY_LEN, Profile};

/// The pairing URL's path.
pub const PAIRING_URL_PATH: &str = "/pair";

/// The pairing payload version this crate writes for a payload with an
/// offer, and reads.
pub const PAIRING_VERSION: u8 = 3;
/// The pairing payload version without an offer, which this crate writes
/// for a payload whose `offer` is `None`, and reads.
pub const PAIRING_VERSION_NO_OFFER: u8 = 2;
/// The length of a pairing offer.
pub const OFFER_LEN: usize = 16;

/// The device code version this crate writes and reads.
pub const DEVICE_CODE_VERSION: u8 = 1;
/// The longest device name, in bytes.
pub const DEVICE_NAME_MAX: usize = 32;

const CHECKSUM_LEN: usize = 4;

/// What a pairing string carries: the server's key and where to reach it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairingPayload {
    /// The server's static X25519 public key.
    pub server_key: [u8; KEY_LEN],
    /// The server's addresses, `host:port`, in order of preference.
    pub addresses: Vec<String>,
    /// The pairing run's random offer, which a pairing request must
    /// carry; `None` in a version 2 payload.
    pub offer: Option<[u8; OFFER_LEN]>,
}

crate::wire! {
    /// A device code's bytes, before base58: a device's key and the name
    /// it chose, checked against the server's key. The text form is the
    /// profile's device-code prefix and the bytes in base58.
    pub struct DeviceCodeV1 {
        /// `DEVICE_CODE_VERSION`, 1.
        version: u8,
        /// The device's static X25519 public key.
        key: [u8; 32],
        /// 1 to 32 bytes of ASCII letters, digits, `-`, `_` or `.`.
        name: bytes<len u8>,
        /// The first 4 bytes of BLAKE2s-256 over the server's public key,
        /// then every field before this one.
        checksum: [u8; 4],
    }
}

/// What a device code carries: the device's key and the name it chose.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceCode {
    /// The device's static X25519 public key.
    pub key: [u8; KEY_LEN],
    /// 1 to 32 bytes of ASCII letters, digits, `-`, `_` or `.`.
    pub name: String,
}

/// Why a pairing string, a pairing URL or a device code was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum PairingStringError {
    /// The text does not start with the profile's pairing prefix (a
    /// pairing string) or device-code prefix (a device code).
    BadPrefix,
    /// A character outside the base58 alphabet.
    BadBase58,
    /// The checksum does not match. For a device code, it may also have
    /// been made for another server.
    BadChecksum,
    /// A version this crate does not know.
    UnknownVersion(u8),
    /// The payload is truncated, has trailing bytes or invalid UTF-8.
    Malformed,
    /// Encoding: more than 255 addresses.
    TooManyAddresses,
    /// Encoding: an address longer than 255 bytes.
    AddressTooLong,
    /// A pairing URL that is not `<scheme>://<host>:<port>/pair#<string>`
    /// with a host the payload carries, or a payload with no address.
    BadUrl,
    /// A device name that is not 1 to 32 bytes of ASCII letters, digits,
    /// `-`, `_` or `.`.
    BadName,
}

impl fmt::Display for PairingStringError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let what = match self {
            PairingStringError::BadPrefix => {
                "it does not start with the pairing prefix (or the device-code prefix)"
            }
            PairingStringError::BadBase58 => "it has a character outside base58",
            PairingStringError::BadChecksum => "its checksum does not match",
            PairingStringError::UnknownVersion(v) => {
                return write!(f, "invalid pairing string: unknown version {v}");
            }
            PairingStringError::Malformed => "its payload is malformed",
            PairingStringError::TooManyAddresses => "there are more than 255 addresses",
            PairingStringError::AddressTooLong => "an address is longer than 255 bytes",
            PairingStringError::BadUrl => {
                "it is not a <scheme>://<host>:<port>/pair# URL for one of its addresses"
            }
            PairingStringError::BadName => {
                "the name is not 1 to 32 ASCII letters, digits, '-', '_' or '.'"
            }
        };
        write!(f, "invalid pairing string: {what}")
    }
}

impl std::error::Error for PairingStringError {}

impl From<WireError> for PairingStringError {
    fn from(_: WireError) -> Self {
        PairingStringError::Malformed
    }
}

/// The pairing payload's layout, written by hand: its addresses are a
/// list of length-prefixed strings and its offer depends on its version.
pub(crate) const PAIRING_PAYLOAD_LAYOUT: Layout = Layout {
    name: "PairingPayload",
    doc: "A pairing string's bytes, before base58: the server's key and where to reach it. \
          The text form is the profile's pairing prefix and the bytes in base58 (Bitcoin \
          alphabet); the pairing URL is `<scheme>://<host>:<port>/pair#<pairing string>`.",
    fields: &[
        Field {
            name: "version",
            kind: "u8",
            bytes: "1",
            meaning: "3 with an offer, 2 without.",
        },
        Field {
            name: "server_key",
            kind: "[u8; 32]",
            bytes: "32",
            meaning: "The server's static X25519 public key.",
        },
        Field {
            name: "addresses",
            kind: "list<bytes<len u8>, count u8>",
            bytes: "1 + Σ(1 + n)",
            meaning: "The server's addresses, `host:port` in UTF-8, in order of preference.",
        },
        Field {
            name: "offer",
            kind: "[u8; 16]",
            bytes: "16",
            meaning: "Version 3 only: the pairing run's random offer.",
        },
        Field {
            name: "checksum",
            kind: "[u8; 4]",
            bytes: "4",
            meaning: "The first 4 bytes of BLAKE2s-256 over every field before this one.",
        },
    ],
};

impl PairingPayload {
    /// The binary payload, with its checksum.
    pub fn to_bytes(&self) -> Result<Vec<u8>, PairingStringError> {
        let mut w = Writer::new();
        w.u8(match self.offer {
            Some(_) => PAIRING_VERSION,
            None => PAIRING_VERSION_NO_OFFER,
        });
        w.array(&self.server_key);
        let count =
            u8::try_from(self.addresses.len()).map_err(|_| PairingStringError::TooManyAddresses)?;
        w.u8(count);
        for addr in &self.addresses {
            w.bytes_u8(addr.as_bytes())
                .map_err(|_| PairingStringError::AddressTooLong)?;
        }
        if let Some(offer) = &self.offer {
            w.array(offer);
        }
        let sum = blake2s_prefix(&[w.as_bytes()]);
        w.array(&sum);
        Ok(w.into_vec())
    }

    /// Reads a binary payload: checksum first, then version, then fields.
    /// Version 3 has an offer, version 2 none (`offer` is `None`); any other
    /// version, such as 1 (with a secret), is
    /// [`PairingStringError::UnknownVersion`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, PairingStringError> {
        let mut r = Reader::new(checked(bytes, &[])?);
        let version = r.u8()?;
        if version != PAIRING_VERSION && version != PAIRING_VERSION_NO_OFFER {
            return Err(PairingStringError::UnknownVersion(version));
        }
        let server_key = r.array()?;
        let addresses = read_strings(&mut r)?;
        let offer = if version == PAIRING_VERSION {
            Some(r.array()?)
        } else {
            None
        };
        r.finish()?;
        Ok(PairingPayload {
            server_key,
            addresses,
            offer,
        })
    }

    /// The text form: the profile's pairing prefix and the payload in
    /// base58.
    pub fn encode(&self, profile: &Profile) -> Result<String, PairingStringError> {
        let bytes = self.to_bytes()?;
        Ok(format!(
            "{}{}",
            profile.pairing_prefix,
            bs58::encode(bytes).into_string()
        ))
    }

    /// The pairing URL: `<scheme>://<host>:<port>/pair#<string>`, where
    /// `<host>:<port>` is the first address that is not loopback, or the
    /// first address if all are.
    pub fn url(&self, profile: &Profile) -> Result<String, PairingStringError> {
        let address = self
            .addresses
            .iter()
            .find(|a| !is_loopback(a))
            .or_else(|| self.addresses.first())
            .ok_or(PairingStringError::BadUrl)?;
        Ok(format!(
            "{}://{address}{PAIRING_URL_PATH}#{}",
            profile.url_scheme,
            self.encode(profile)?
        ))
    }

    /// Whether any address can be reached from another machine.
    pub fn has_remote_address(&self) -> bool {
        self.addresses.iter().any(|a| !is_loopback(a))
    }

    /// Reads the text form or the pairing URL. Surrounding whitespace, as
    /// from a paste or a scan, is ignored. A URL's host must be one of the
    /// payload's addresses.
    pub fn decode(profile: &Profile, s: &str) -> Result<Self, PairingStringError> {
        let s = s.trim();
        match after_scheme(profile, s) {
            Some(rest) => Self::read_url_rest(profile, rest),
            None => Self::decode_string(profile, s),
        }
    }

    /// Reads the pairing URL only; the bare text form is
    /// [`PairingStringError::BadUrl`]. Surrounding whitespace is ignored.
    pub fn from_url(profile: &Profile, s: &str) -> Result<Self, PairingStringError> {
        let rest = after_scheme(profile, s.trim()).ok_or(PairingStringError::BadUrl)?;
        Self::read_url_rest(profile, rest)
    }

    fn read_url_rest(profile: &Profile, rest: &str) -> Result<Self, PairingStringError> {
        let (before, string) = rest.split_once('#').ok_or(PairingStringError::BadUrl)?;
        let address = before
            .strip_suffix(PAIRING_URL_PATH)
            .ok_or(PairingStringError::BadUrl)?;
        let payload = Self::decode_string(profile, string)?;
        if !payload.addresses.iter().any(|a| a == address) {
            return Err(PairingStringError::BadUrl);
        }
        Ok(payload)
    }

    fn decode_string(profile: &Profile, s: &str) -> Result<Self, PairingStringError> {
        Self::from_bytes(&from_base58(s, &profile.pairing_prefix)?)
    }
}

/// A 1-byte count, then each a `bytes<len u8>` in UTF-8.
fn read_strings(r: &mut Reader<'_>) -> Result<Vec<String>, PairingStringError> {
    let count = r.u8()?;
    (0..count)
        .map(|_| {
            String::from_utf8(r.bytes_u8()?.to_vec()).map_err(|_| PairingStringError::Malformed)
        })
        .collect()
}

/// What follows `<scheme>://`, if `s` starts with it.
fn after_scheme<'a>(profile: &Profile, s: &'a str) -> Option<&'a str> {
    s.strip_prefix(&*profile.url_scheme)
        .and_then(|r| r.strip_prefix("://"))
}

impl DeviceCode {
    /// Whether `name` may be a device's name: 1 to 32 bytes of ASCII
    /// letters, digits, `-`, `_` or `.`.
    pub fn valid_name(name: &str) -> bool {
        (1..=DEVICE_NAME_MAX).contains(&name.len())
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    }

    /// The text form for the server whose key is `server_key`: the
    /// profile's device-code prefix and the code in base58.
    pub fn encode(
        &self,
        profile: &Profile,
        server_key: &[u8; KEY_LEN],
    ) -> Result<String, PairingStringError> {
        if !Self::valid_name(&self.name) {
            return Err(PairingStringError::BadName);
        }
        let mut code = DeviceCodeV1 {
            version: DEVICE_CODE_VERSION,
            key: self.key,
            name: self.name.as_bytes().to_vec(),
            checksum: [0; CHECKSUM_LEN],
        };
        let bytes = code.to_bytes()?;
        code.checksum = blake2s_prefix(&[server_key, &bytes[..bytes.len() - CHECKSUM_LEN]]);
        Ok(format!(
            "{}{}",
            profile.device_code_prefix,
            bs58::encode(code.to_bytes()?).into_string()
        ))
    }

    /// Reads the text form, checking it against `server_key`.
    /// Surrounding whitespace is ignored. A code made for another server
    /// fails as [`PairingStringError::BadChecksum`].
    pub fn decode(
        profile: &Profile,
        s: &str,
        server_key: &[u8; KEY_LEN],
    ) -> Result<Self, PairingStringError> {
        let bytes = from_base58(s.trim(), &profile.device_code_prefix)?;
        let body = checked(&bytes, server_key)?;
        if body[0] != DEVICE_CODE_VERSION {
            return Err(PairingStringError::UnknownVersion(body[0]));
        }
        let code = DeviceCodeV1::from_bytes(&bytes)?;
        let name = String::from_utf8(code.name).map_err(|_| PairingStringError::Malformed)?;
        if !Self::valid_name(&name) {
            return Err(PairingStringError::BadName);
        }
        Ok(DeviceCode {
            key: code.key,
            name,
        })
    }
}

/// The base58 after `prefix`.
fn from_base58(s: &str, prefix: &str) -> Result<Vec<u8>, PairingStringError> {
    let rest = s
        .strip_prefix(prefix)
        .ok_or(PairingStringError::BadPrefix)?;
    bs58::decode(rest)
        .into_vec()
        .map_err(|_| PairingStringError::BadBase58)
}

/// The body of `bytes`, at least one byte long, once its trailing checksum
/// matches BLAKE2s-256 of `salt` then the body.
fn checked<'a>(bytes: &'a [u8], salt: &[u8]) -> Result<&'a [u8], PairingStringError> {
    if bytes.len() < 1 + CHECKSUM_LEN {
        return Err(PairingStringError::Malformed);
    }
    let (body, sum) = bytes.split_at(bytes.len() - CHECKSUM_LEN);
    if blake2s_prefix(&[salt, body]) != sum {
        return Err(PairingStringError::BadChecksum);
    }
    Ok(body)
}

/// Whether `host:port` names this machine only: `localhost`, `127.0.0.0/8`
/// or `[::1]`.
fn is_loopback(address: &str) -> bool {
    let host = address.rsplit_once(':').map_or(address, |(host, _)| host);
    let host = host.trim_start_matches('[').trim_end_matches(']');
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

/// The first 4 bytes of BLAKE2s-256 over `parts`, in order.
fn blake2s_prefix(parts: &[&[u8]]) -> [u8; CHECKSUM_LEN] {
    let mut hasher = Blake2s256::new();
    for part in parts {
        hasher.update(part);
    }
    let digest = hasher.finalize();
    [digest[0], digest[1], digest[2], digest[3]]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn payload(offer: Option<[u8; OFFER_LEN]>) -> PairingPayload {
        PairingPayload {
            server_key: [7; KEY_LEN],
            addresses: vec!["box.example.test:7347".into(), "127.0.0.1:7347".into()],
            offer,
        }
    }

    /// An older decoder, which read version 2 only: kept
    /// here to show what an older app does with a version 3 link.
    fn decode_v2_only(bytes: &[u8]) -> Result<PairingPayload, PairingStringError> {
        let mut r = Reader::new(checked(bytes, &[])?);
        let version = r.u8()?;
        if version != 2 {
            return Err(PairingStringError::UnknownVersion(version));
        }
        let server_key = r.array()?;
        let addresses = read_strings(&mut r)?;
        r.finish()?;
        Ok(PairingPayload {
            server_key,
            addresses,
            offer: None,
        })
    }

    #[test]
    fn an_offer_is_written_as_version_3_and_read_back() {
        let p = payload(Some(std::array::from_fn(|i| i as u8)));
        let bytes = p.to_bytes().unwrap();
        assert_eq!(bytes[0], PAIRING_VERSION);
        assert_eq!(PAIRING_VERSION, 3);
        // version, key, count, two addresses, offer, checksum
        assert_eq!(
            bytes.len(),
            1 + KEY_LEN + 1 + 22 + 15 + OFFER_LEN + CHECKSUM_LEN
        );
        assert_eq!(PairingPayload::from_bytes(&bytes).unwrap(), p);
        let hl = Profile::builder().url_scheme("hltest").build().unwrap();
        assert_eq!(
            PairingPayload::decode(&hl, &p.url(&hl).unwrap()).unwrap(),
            p
        );
    }

    #[test]
    fn no_offer_is_written_as_version_2_and_read_back() {
        let p = payload(None);
        let bytes = p.to_bytes().unwrap();
        assert_eq!(bytes[0], PAIRING_VERSION_NO_OFFER);
        assert_eq!(PairingPayload::from_bytes(&bytes).unwrap(), p);
        // The old decoder reads it too.
        assert_eq!(decode_v2_only(&bytes).unwrap(), p);
    }

    #[test]
    fn a_version_2_decoder_refuses_version_3_as_unknown() {
        let bytes = payload(Some([9; OFFER_LEN])).to_bytes().unwrap();
        assert_eq!(
            decode_v2_only(&bytes),
            Err(PairingStringError::UnknownVersion(3))
        );
    }

    #[test]
    fn a_version_3_payload_without_its_offer_is_malformed() {
        // A version 2 body relabelled as version 3, with a fresh checksum.
        let mut body = payload(None).to_bytes().unwrap();
        body.truncate(body.len() - CHECKSUM_LEN);
        body[0] = PAIRING_VERSION;
        let sum = blake2s_prefix(&[&body]);
        body.extend_from_slice(&sum);
        assert_eq!(
            PairingPayload::from_bytes(&body),
            Err(PairingStringError::Malformed)
        );
        // And a version 2 payload with 16 trailing bytes is malformed too.
        let mut body = payload(Some([1; OFFER_LEN])).to_bytes().unwrap();
        body.truncate(body.len() - CHECKSUM_LEN);
        body[0] = PAIRING_VERSION_NO_OFFER;
        let sum = blake2s_prefix(&[&body]);
        body.extend_from_slice(&sum);
        assert_eq!(
            PairingPayload::from_bytes(&body),
            Err(PairingStringError::Malformed)
        );
    }

    #[test]
    fn other_versions_are_unknown() {
        for v in [0u8, 1, 4, 255] {
            let mut body = payload(None).to_bytes().unwrap();
            body.truncate(body.len() - CHECKSUM_LEN);
            body[0] = v;
            let sum = blake2s_prefix(&[&body]);
            body.extend_from_slice(&sum);
            assert_eq!(
                PairingPayload::from_bytes(&body),
                Err(PairingStringError::UnknownVersion(v))
            );
        }
    }
}
