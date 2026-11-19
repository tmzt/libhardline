# Wire format

Generated from each message's `LAYOUT` by `cargo test -p libhardline-proto`; `UPDATE=1 cargo test -p libhardline-proto` rewrites it. Do not edit by hand.

Integers are big-endian. A message is refused if it is truncated or has bytes after its last field.

## Frame (on the stream)

Every Noise message, handshake or transport, on the stream. The client's very first byte, before its first frame, is the mode: 0x02 to reconnect (IK), 0x03 for a pairing request (NK).

| Field | Kind | Bytes | Meaning |
| --- | --- | --- | --- |
| `length` | `u16` | 2 | The Noise message's length, at most 65535. |
| `message` | `rest` | length | The Noise message. |

## Frame (plaintext)

A transport message's plaintext after the handshake: one chunk of an app message. A message is its frames' chunks in order, up to the first whose more bit is 0, at most 1 MiB; every frame of one message carries the same protocol number.

| Field | Kind | Bytes | Meaning |
| --- | --- | --- | --- |
| `flag` | `u8` | 1 | The flag byte, below. |
| `chunk` | `rest` | the rest | At most 65518 bytes of the message. |

## Flag byte

The bits of a frame's flag byte, low to high.

| Field | Kind | Bytes | Meaning |
| --- | --- | --- | --- |
| `more` | `bit 0` | 1 bit | 0: the message's last chunk; 1: more follow. |
| `reserved` | `bits 1-3` | 3 bits | Zero; a frame with any set is refused. |
| `protocol` | `bits 4-7` | 4 bits | The app's protocol number, 0 to 14. 15 is reserved for an extended number and refused. |

## PairingPayload

A pairing string's bytes, before base58: the server's key and where to reach it. The text form is the profile's pairing prefix and the bytes in base58 (Bitcoin alphabet); the pairing URL is `<scheme>://<host>:<port>/pair#<pairing string>`.

| Field | Kind | Bytes | Meaning |
| --- | --- | --- | --- |
| `version` | `u8` | 1 | 3 with an offer, 2 without. |
| `server_key` | `[u8; 32]` | 32 | The server's static X25519 public key. |
| `addresses` | `list<bytes<len u8>, count u8>` | 1 + Σ(1 + n) | The server's addresses, `host:port` in UTF-8, in order of preference. |
| `offer` | `[u8; 16]` | 16 | Version 3 only: the pairing run's random offer. |
| `checksum` | `[u8; 4]` | 4 | The first 4 bytes of BLAKE2s-256 over every field before this one. |

## DeviceCodeV1

A device code's bytes, before base58: a device's key and the name it chose, checked against the server's key. The text form is the profile's device-code prefix and the bytes in base58.

| Field | Kind | Bytes | Meaning |
| --- | --- | --- | --- |
| `version` | `u8` | 1 | `DEVICE_CODE_VERSION`, 1. |
| `key` | `[u8; 32]` | 32 | The device's static X25519 public key. |
| `name` | `bytes<len u8>` | 1 + n | 1 to 32 bytes of ASCII letters, digits, `-`, `_` or `.`. |
| `checksum` | `[u8; 4]` | 4 | The first 4 bytes of BLAKE2s-256 over the server's public key, then every field before this one. |

## PairRequestV1

A pairing request's bytes: the first handshake message's payload.

| Field | Kind | Bytes | Meaning |
| --- | --- | --- | --- |
| `version` | `u8` | 1 | `PAIR_MESSAGE_VERSION`, 1. |
| `device_key` | `[u8; 32]` | 32 | The device's new static X25519 public key, `D`. |
| `name` | `bytes<len u8>` | 1 + n | The device's name: 1 to 32 bytes of ASCII letters, digits, `-`, `_` or `.`. |
| `offer` | `[u8; 16]` | 16 | The offer from the pairing link. |

## PairAckAcceptedV1

An accepted pairing ack's bytes: the second handshake message's payload.

| Field | Kind | Bytes | Meaning |
| --- | --- | --- | --- |
| `version` | `u8` | 1 | `PAIR_MESSAGE_VERSION`, 1. |
| `status` | `u8` | 1 | 0: accepted. |
| `expires_in_secs` | `u16` | 2 | The seconds left on the offer. |

## PairAckRefusedV1

A refused pairing ack's bytes: the second handshake message's payload.

| Field | Kind | Bytes | Meaning |
| --- | --- | --- | --- |
| `version` | `u8` | 1 | `PAIR_MESSAGE_VERSION`, 1. |
| `status` | `u8` | 1 | 1: refused. |
| `reason` | `u8` | 1 | Why: 1 wrong offer, 2 expired, 3 busy, 4 malformed. |

## PairResultV1

A pairing result's bytes: one message on the open session.

| Field | Kind | Bytes | Meaning |
| --- | --- | --- | --- |
| `version` | `u8` | 1 | `PAIR_MESSAGE_VERSION`, 1. |
| `result` | `u8` | 1 | 0 added, 1 refused, 2 expired. |
