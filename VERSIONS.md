# Versions

Each crate's version changes, oldest first, under Critical Rule 5.

## libhardline-proto 0.1.0 — 2026-11-19 (the commit tagged `libhardline-proto-v0.1.0`)

First release, extracted from flankr (no earlier version).

- Added: `Profile`, `ProfileBuilder` and `ProfileError` (no default scheme; `hardline*` refused).
- Added: the `wire!` macro, `Reader`, `Writer`, `WireError`, `Version`, `LAYOUTS` and `wire::markdown`.
- Added: `Frame` (the flag byte for protocols 0 to 14), `FrameError` and the link constants.
- Added: `PairingPayload`, `DeviceCode`, `PairRequest`, `PairAck`, `PairRefusal`, `PairResult`, their errors, `pairing_words`, `fingerprint`, `fingerprint_words`, `remote_id`.
