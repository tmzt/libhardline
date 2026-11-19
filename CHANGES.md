## 2026-11-19 17:16 EST — Crates created at 0.1.0 before their content

Plan: flankr's `docs/design/20261119_02_LIBHARDLINE_EXTRACTION_PLAN.md`,
step 1 and step 6. Each crate was added to the workspace empty, already at
`version = "0.1.0"`, so that the agents implementing steps 3 to 6 in
parallel touch only their own crate's files. Version 0.1.0 is first
released when step 6 ends: each crate's `VERSIONS.md` entry is written
then, in one commit per crate that also completes it, and that commit is
tagged `<crate>-v0.1.0`, rather than the empty crate's commit.
