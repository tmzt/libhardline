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
