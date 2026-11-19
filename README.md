# libhardline

libhardline is a Noise link between an app and a backend it has paired
with. The app reads a pairing URL, QR code or pasted string, both sides
show the same six words, and from then on the app reconnects with its own
key, which stays in the platform's key store. The library is sans-IO: the
link, the pairing session and the VPN providers are state machines that
take bytes and time in and hand back bytes to send, events and timers, and
async adapters for tokio and futures-io are opt-in.

It was extracted from flankr, its first user, under flankr's plan
[Extracting the link, pairing, remotes and VPN code into libhardline](https://github.com/tmzt/flankr/blob/main/docs/design/20261119_02_LIBHARDLINE_EXTRACTION_PLAN.md).

## Crates

| Crate | What it is |
| --- | --- |
| `libhardline` | the facade; no default features |
| `libhardline-proto` | the wire format and `Profile` |
| `libhardline-core` | the link and pairing state machines, the key-vault traits, the remotes list |
| `libhardline-server` | the backend's pairing server |
| `libhardline-vpn` | VPN providers (`vpn-tailscale`, `vpn-bitmot`) |
| `libhardline-jsonrpc` | JSON-RPC 2.0 types on a protocol number the app chooses |
| `libhardline-tokio` | the tokio adapter (feature `tokio`) |
| `libhardline-async` | the futures-io adapter (feature `async-compat`) |
| `libhardline-files` | file-backed vault and blob store (feature `files`) |

Every app names its own URL scheme with `Profile::builder().url_scheme(…)`;
there is no default, and `hardline` itself is refused. Layered protocols
are the app's own: any serializer works for them, such as postcard or
serde_json.

## License

Apache License, Version 2.0; see [LICENSE](LICENSE).

## Architectural decisions

| Document | Date | Status | Decision |
| --- | --- | --- | --- |
