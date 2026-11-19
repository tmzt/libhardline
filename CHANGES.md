## 2026-11-19 17:16 EST — Crates created at 0.1.0 before their content

Plan: flankr's `docs/design/20261119_02_LIBHARDLINE_EXTRACTION_PLAN.md`,
step 1 and step 6. Each crate was added to the workspace empty, already at
`version = "0.1.0"`, so that the agents implementing steps 3 to 6 in
parallel touch only their own crate's files. Version 0.1.0 is first
released when step 6 ends: each crate's `VERSIONS.md` entry is written
then, in one commit per crate that also completes it, and that commit is
tagged `<crate>-v0.1.0`, rather than the empty crate's commit.

## 2026-11-19 17:21 EST — FileVault's names follow FileKeyStore's files

Plan: flankr's `docs/design/20261119_02_LIBHARDLINE_EXTRACTION_PLAN.md`,
decision 6 and step 5. Keeping `FileKeyStore`'s layout means keeping its
file names: the key `noise.static` is the file `key`, `noise.static.<id>`
is `key.<id>`, and the blobs `remotes` and `server` are `remotes.toml`
and `server.toml`. `FileVault` therefore refuses other key names with
`InvalidName`, as `FileKeyStore` did. Other blob names, which
`FileKeyStore` never had, are stored as `<name>.blob`.

## 2026-11-19 17:27 EST — The authorized-keys entry's roles, extra keys and header

Plan: flankr's `docs/design/20261119_02_LIBHARDLINE_EXTRACTION_PLAN.md`,
decision 3 (the `src/server/link/auth.rs` row) and step 5. Today's file has
no `protocol` field: each entry has a list, `protocols = ["companion"]`.
So that the file reads and writes unchanged, `AuthEntry`'s roles are
`pub roles: Vec<String>`, stored as `protocols`, rather than one
`role: String` stored as `protocol`. The keys flankr adds for itself
(`agents`, `approve`) are not libhardline's: they are kept in
`AuthEntry::extra` (a `toml::Table` flattened into the entry), written
back in place, and kept from the old entry when `add` replaces one, as
`agents` and `approve` were. The file's header comment named flankr, so
`add` and `remove` take the header as an argument; flankr passes its
own and writes the same bytes.

## 2026-11-19 17:27 EST — Address choice: VpnOffer and OnlyThisMachine

Plan: the same, decision 8 (`AddressPolicy`) and decision 3 (the
`src/server/link/mod.rs` row). `AddressPolicy::offer(bound, vpn,
&dyn Machine)` needs to know whether a VPN is set even when it gave no
address (the machine's name is then not offered, as today), so the VPN's
state is a `VpnOffer` (`None`, `Unreached`, `At(address)`).
`Discover` refuses an offer only this machine can reach with
`OnlyThisMachine { addresses }`; the hint the daemon shows with it, which
names flankr's flags, stays in flankr. `LoopbackOnly` offers the bound
loopback addresses; flankr's `loopback_offers` fallback (all bound
addresses when `Discover` refuses) stays in flankr. `valid_host` is
public, for `ThisMachine` in libhardline-tokio.
