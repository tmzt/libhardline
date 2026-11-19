# Versions

Each crate's version changes, oldest first, under Critical Rule 5.

## libhardline-proto 0.1.0 — 2026-11-19 (the commit tagged `libhardline-proto-v0.1.0`)

First release, extracted from flankr (no earlier version).

- Added: `Profile`, `ProfileBuilder` and `ProfileError` (no default scheme; `hardline*` refused).
- Added: the `wire!` macro, `Reader`, `Writer`, `WireError`, `Version`, `LAYOUTS` and `wire::markdown`.
- Added: `Frame` (the flag byte for protocols 0 to 14), `FrameError` and the link constants.
- Added: `PairingPayload`, `DeviceCode`, `PairRequest`, `PairAck`, `PairRefusal`, `PairResult`, their errors, `pairing_words`, `fingerprint`, `fingerprint_words`, `remote_id`.

## libhardline-core 0.1.0 — 2026-11-19 (the commit tagged `libhardline-core-v0.1.0`)

First release, extracted from flankr (no earlier version).

- Added: the vault traits `NoiseKey`, `KeyVault`, `BlobStore`, `with_key`, `VaultError`, `NoiseSecret`, `MemoryVault`.
- Added: the sans-IO `Connection` with `Output` and `Event`, `Incoming`, `Mode`, `PairRequest`, `PairSession`, `PairEvent`, `generate_offer`.
- Added: `Client` and `ClientBuilder`, `StaticKey`, `StaticKeypair`, `VaultStaticKey`, `Backoff`, `LinkError`, `CloseReason`.
- Added: the remotes list (`RemoteId`, `ServerRecord`, `Remotes`, `RemoteInfo`, `RemotesStore`), `read_pairing` and `PastedLink`, `scan::read` and `Pairing`.

## libhardline-server 0.1.0 — 2026-11-19 (the commit tagged `libhardline-server-v0.1.0`)

First release, extracted from flankr (no earlier version).

- Added: `Server` and `ServerBuilder`, `Offer` and its events, `AuthEntry`, `AuthFile`, `keyfile`, `AddressPolicy`, `Machine`, `FakeMachine`.

## libhardline-vpn 0.1.0 — 2026-11-19 (the commit tagged `libhardline-vpn-v0.1.0`)

First release, extracted from flankr (no earlier version).

- Added: `Vpn` and `VpnBuilder` (a required service prefix), `VpnChoice`, `VpnAddress`, `VpnError`, the `task` module (`VpnAction`, `CommandSpec`, `ServiceSpec`, `Task`), and the Tailscale, Bitmot and fake providers (features `vpn-tailscale`, `vpn-bitmot`).

## libhardline-jsonrpc 0.1.0 — 2026-11-19 (the commit tagged `libhardline-jsonrpc-v0.1.0`)

First release, extracted from flankr (no earlier version).

- Added: `JsonRpc::on`, `DecodeError`, `Id`, `Request`, `Notification`, `Response`, `ErrorObject`, `Incoming` and the standard error codes.

## libhardline-tokio 0.1.0 — 2026-11-19 (the commit tagged `libhardline-tokio-v0.1.0`)

First release, extracted from flankr (no earlier version).

- Added: `LinkStream`, `LinkReader`, `LinkWriter`, `reconnect`, `accept`, `accept_incoming`, `accept_pair`, `request_pairing`, `request_pairing_over`, `connect`, `check`, `revoke`, `tcp_connect`, `listen`, `Listener`, `PairingRun`, `ThisMachine` and the VPN driver `vpn::drive`.

## libhardline-async 0.1.0 — 2026-11-19 (the commit tagged `libhardline-async-v0.1.0`)

First release, extracted from flankr (no earlier version).

- Added: `LinkStream`, `reconnect`, `connect`, `accept`, `accept_incoming`, `accept_pair` and `request_pairing` over futures-io.

## libhardline-files 0.1.0 — 2026-11-19 (the commit tagged `libhardline-files-v0.1.0`)

First release, extracted from flankr (no earlier version).

- Added: `FileVault` and `FileBlobStore`, in the file layout flankr's companion used.

## libhardline 0.1.0 — 2026-11-19 (the commit tagged `libhardline-v0.1.0`)

First release, extracted from flankr (no earlier version).

- Added: the facade, re-exporting libhardline-core, with features `server`, `vpn-tailscale`, `vpn-bitmot`, `jsonrpc`, `files`, `tokio` and `async-compat`; the `pair_server` and `pair_client` examples.
