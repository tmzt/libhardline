# Critical rules for tmeade / tmzt projects

These rules apply to **every project created by tmeade (GitHub: tmzt)**:
the repositories under `~/src/` that are his own, and any new project
started for him. They do not apply to third-party repositories, forks of
other people's work, or upstream code vendored into a project. Their
canonical copy is `rules/CRITICAL_RULES.md` in `~/src/rules` on the Mac
mini (`timothys-mac-mini-1` on Tailscale), published at
`github.com/tmzt/rules`. A `~/src/rules` on any other machine is not the
canonical copy; every other copy, this one included if it is elsewhere, is
derived from it (see "Where these rules live").

## Where these rules live

1. The canonical copy of these rules is `rules/CRITICAL_RULES.md` in the
   public repository `github.com/tmzt/rules`, checked out at `~/src/rules`.
   Every other copy is derived from it: `~/.claude/rules/CRITICAL_RULES.md`
   and the start of each project's `AGENTS.md`.
2. Any change to these rules, by an owner or an agent, from any project, is
   made in `~/src/rules`, under that repository's own `AGENTS.md`, and then
   copied out. A derived copy is never edited in place; where one differs
   from the canonical copy, the canonical copy is right.
3. The rules are language-agnostic. What differs between languages (the
   commands for Rule 3.4, where Rule 5 keeps a version) is given here as
   examples, and each project names its own in its `AGENTS.md`.

## A project's `AGENTS.md`

A project's `AGENTS.md` starts with these rules, byte for byte, then a line
`---` and a section `# This project: <name>` that adds what is specific to
the project: its languages and layout, its packages, and its commands for
Rule 3.4 and Rule 5. The project section adds to the rules and is more
specific where it applies; it does not restate or change the rules text.

When a tmeade project has no `AGENTS.md` yet, create one that way, along
with an empty `CHANGES.md`, a `docs/design/` folder, a README laid out as
in Rule 4, and a `repowiki.toml` (see "Repowiki" below), each in its own
commit (Rule 3.1). For a library with a public API, also add `VERSIONS.md`
(Rule 5).

## CRITICAL RULE 0: THE CHANGES.MD PROTOCOL

Before writing, modifying or deleting code for a new planned work item:

1. Only planned new work, feature plans and architectural changes are
   appended to the bottom of `CHANGES.md`. Routine implementation work that
   follows an existing plan does not need its own addendum.
2. Each addendum is timestamped (`## YYYY-MM-DD HH:MM TZ — <subject>`, from the
   system clock) and names the plan it belongs to. Entries are appended, never
   edited.
3. Departures from a frozen plan (Rule 1.7) are recorded as addenda here.
4. Updates are small, incremental steps. No large, unannounced redesigns of
   the codebase.

## CRITICAL RULE 1: SPECS AND PLANS

1. Specs and plans live in `docs/design/`, named `YYYYMMDD_NN_NAME.md`. `NN` is
   the sequence within the day, and plans end in `_PLAN`. Each starts with YAML
   front matter: `title`, `date`, `status`, what it covers, its sources, and
   related or dependent documents.
2. Plans are written in plain engineering language that a person could build
   from alone: concrete interfaces, data layouts, numbers and paths, and
   numbered steps, each ending with **Done when:** stating what works at that
   point.
3. `status` is one of:
   - `Draft`: being worked out, changed only by amendments;
   - `Hold`: no work may start or continue until an amendment returns it to
     `Draft`;
   - `In implementation`: frozen.
   - `Implemented`: every step is done and its **Done when:** holds. It stays
     frozen, and living sections stay open. It is set by an amendment that lists
     the commits implementing each step, in the commit that completes the last
     step or in a later one.
   - `Superseded (by <plan>)`: replaced before implementation by the named
     plan, which carries its content forward. Nothing in it is implemented.
     It is set with an amendment naming the replacement and what moved where.
   - `Retired (by <plan>)`: implemented, in whole or in part, and then
     removed by the named plan; its code no longer exists. It is set with an
     amendment naming that plan, the commit that removed the code, and the
     last commit that still has it, so the code can be recovered from
     history (for example `git checkout <commit> -- <paths>`). It stays
     frozen.
   - `Consolidated (by <plan>)`: implemented in part, with every step not
     yet done gathered into the named plan (Rule 1.8). Unlike `Superseded`
     and `Retired`, the code of its implemented steps stays and is still
     relied on. It is set with the amendment Rule 1.8 requires, and it stays
     frozen. If that code is later removed, it becomes `Retired (by <plan>)`,
     and that amendment also names the consolidating plan.

   The front-matter `status` is the only part of a document edited in place,
   and every status change gets its own amendment.
4. An amendment is appended to the end of the document as
   `## Amendment — YYYY-MM-DD HH:MM TZ: <subject>`. The body is never rewritten.
   An amendment states which earlier text it replaces; where they disagree, the
   later amendment wins. Timestamps come from the system clock, never typed by
   hand, and a wrong one is corrected by a later note, not by editing.
5. The first commit that implements a plan sets `status: In implementation`
   and appends an amendment saying implementation has started and the document
   is now immutable. After that it changes only on the owner's explicit
   instruction.
6. A plan may name **living sections** in its front matter. These stay open
   after implementation starts: new entries are appended as amendments, and an
   entry is fixed once its item is implemented. Implementation records, such as
   which commits implemented an entry, are appended as amendments, not filled in
   place.
7. When implementation departs from a frozen plan:
   - small departures needed to make the plan work are recorded in an addendum
     to `CHANGES.md`, naming the plan, the step and the reason;
   - a departure that changes behaviour or an interface others depend on is
     discussed with the owner first (Rule 2), then recorded;
   - a frozen plan is never edited to match the code. A larger change of
     direction becomes a new dated plan that names the one it replaces.
8. When the work on one subject is spread across the open steps of several
   plans, a new plan may gather it:
   1. The consolidating plan names in its front matter every document it
      gathers from. It has a section accounting for every open step of
      each, and for each part of a step where only part moves. Each one is
      either *done* (with its commits; work whose **Done when:** was never
      checked is not done), *carried* (to which step) or *dropped* (and
      why). No open step is left out.
   2. Where the gathered steps have different **Done when:** conditions, it
      states one condition that replaces them and names the ones it
      replaces. It also states at least one thing its sources did not, such
      as an interface, a number or a path. A plan that only restates them
      has moved the work without advancing it.
   3. Each document it gathers from takes an amendment naming the
      consolidating plan and giving that document's part of the accounting.
      A document with no open steps left becomes
      `Consolidated (by <plan>)`, or `Superseded (by <plan>)` if none of it
      was implemented. A document that still has open steps keeps its
      status.
   4. The owner's approval of the consolidating plan is the owner's
      instruction (Rule 1.5) for those amendments. They are written in the
      commit that adds the consolidating plan.
   5. If the consolidating plan is itself superseded before it is
      implemented, the steps it gathered go with it to the plan that
      replaces it. They are not returned to the documents they came from.

## CRITICAL RULE 2: DISCUSS BEFORE CHANGING A PLAN

1. A change to a spec or plan is proposed to the owner first: what changes,
   where and why. Nothing is written to the document until the owner agrees.
2. Refinements made during the discussion go into the proposal, not the file.
   Once agreed, the whole change is written as **one** amendment, not a series
   of amendments that replace one another.

## CRITICAL RULE 3: COMMITS AND EVIDENCE

1. At most one package per commit: a Rust crate, a Go module, an npm
   package, a Python package, or another subproject the project's
   `AGENTS.md` names. Repository-level files go in their own commits:
   `AGENTS.md`, the workspace manifest (a Cargo workspace, `go.work`, a
   root `package.json` with workspaces), evidence logs, tooling config and
   scripts. The one exception is adding a package to the workspace in that
   package's first commit.
2. A plan's status change and its immutable marker go in the commit that starts
   implementing it.
3. Commits name their paths explicitly (`git add <paths>`,
   `git commit -- <paths>`), so unrelated work in progress, including another
   agent's, is never swept in. Commits already on the shared branch are never
   amended or rewritten.
4. Before each code commit, the changed package passes its formatter check,
   its linter with no new warnings, and its tests. The project's `AGENTS.md`
   names the exact commands. For example:

   | Language | Formatter check | Linter | Tests |
   | --- | --- | --- | --- |
   | Rust | `cargo fmt -p <crate> -- --check` | `cargo clippy -p <crate> --all-targets` | `cargo test -p <crate>` |
   | Go | `gofmt -l .` prints nothing | `go vet ./...` | `go test ./...` |
   | TypeScript | `prettier --check .` | `eslint .` and `tsc --noEmit` | `npm test` |
   | Python | `ruff format --check` | `ruff check` | `pytest` |
5. Renders and other generated evidence go under the gitignored `out/`. Each
   area keeps its own log file. Entries are appended under dated headings, with
   `./`-relative links and descriptions that stand on their own without the
   images. Earlier entries are never edited. Each run of evidence gets its
   own directory in its area, named like the plans: `YYYYMMDD_NN_name/`, with
   `NN` the sequence within the day (for example
   `out/fonts/20261023_01_cap_clipping/`).
6. Other documents under `docs/` that record findings, such as
   `docs/FONT_<NAME>.md`, are append-only. Each addition is a section headed
   `## YYYY-MM-DD HH:MM TZ — <subject>`, timestamped from the system clock.
   Earlier sections are never edited; a correction is a later dated section
   that says what it corrects.

## CRITICAL RULE 4: THE README AND ITS DECISION TABLE

1. `README.md` is laid out in this order, so every section has a fixed
   place:
   1. a short introduction: what the project is, in a paragraph or two;
   2. the rest of the README: usage, features, building, licences and so on;
   3. `## Architectural decisions`, last: one GitHub Markdown table listing
      every spec and plan in `docs/design/`, oldest first. Nothing follows
      the table.

   The critical rules live in `AGENTS.md` only; the README does not repeat
   or summarise them.
2. Columns: **Document** (the title, as a relative link such as
   `[Camera view and capture](docs/design/20261014_01_CAMERA_VIEW_AND_CAPTURE_PLAN.md)`;
   no absolute or GitHub URLs), **Date** (from its front matter), **Status**
   (exactly its front-matter `status`, including `Superseded (by <link>)`,
   `Retired (by <link>)` and `Consolidated (by <link>)`),
   and **Decision** (one line: what it decides, and why it is at that status).
3. A row is added in the commit that adds the document, and updated in the
   same commit as every status-change amendment. This is an exception to
   Rule 3.1. The table is a summary: the documents and their amendments stay
   the record.

## CRITICAL RULE 5: VERSIONS AND TAGS

1. The commit that changes the project's version is tagged `v<version>`
   (for example `git tag v0.3.0 <commit>`) as soon as it is committed. A
   tag that has been pushed is never moved or deleted. Where the version is
   kept, for example: Rust, `version` in `Cargo.toml`; TypeScript,
   `version` in `package.json`; Python, `version` in `pyproject.toml`; Go,
   which keeps no version in `go.mod`, only the tag, so the version changes
   in the commit that adds its `VERSIONS.md` entry.
2. `VERSIONS.md` records each version change, and only version changes:
   one entry per version, appended oldest first, headed
   `## <version> — YYYY-MM-DD (<short commit>, tag v<version>)`. The entry
   lists the public API changes since the previous version: what was added,
   changed or removed, with breaking changes marked **Breaking**. Internal
   changes are not listed, and commits that do not change the version get no
   entry. Earlier entries are never edited.
3. The `VERSIONS.md` entry is in the same commit as the version change. This
   is an exception to Rule 3.1.
4. While the version is `0.x`, the bump follows the public API change. A
   release whose public API changes are not strictly additive bumps the minor
   version (`0.x.y` to `0.(x+1).0`): anything removed, renamed or changed in
   signature or type, behaviour a caller can observe changing, or a variant or
   field added to an exhaustive public enum or struct. A release whose changes
   are strictly additive, or change no public API, bumps the patch version
   (`0.x.y` to `0.x.(y+1)`). This applies from the version at which a project
   adopts these rules; earlier versions are not re-labelled.
5. The public API rule is recursive through dependencies. When a project with
   a public API moves a dependency to a version that is not semver-compatible
   with the one it used (for a `0.x` dependency, a new minor version; from
   1.0, a new major version), its own release is not strictly additive and
   bumps its minor version under Rule 5.4 (its major version from 1.0), even
   when its own code does not change. Every project with a public API that
   depends on it does the same when it takes that release, and so on up the
   chain. The `VERSIONS.md` entry names the dependency with its old and new
   versions and marks the change **Breaking**. A repository with no public
   API (an application) only updates its manifest and lock file.

## Repowiki

Project documentation is browsed with repowiki (`~/src/repowiki`), a static
viewer that collects each registered project's README, `docs/` and plans.
To register a new project:

1. Add `repowiki.toml` at the project root:

   ```toml
   # repowiki.toml
   # Read by repowiki's collector from the repository root.

   # Landing page of the registered site.
   default_route = "/README"

   # Symlinked as static files, not listed in navigation. out/ is gitignored
   # render output; its images resolve as ./out/... and stay unlisted.
   static_dirs = ["out"]

   [crate_resolution]
   # Only these folders become navigation groups; docs/design/*.md is grouped
   # as a "design" package, one entry per plan.
   prefixes = ["docs"]
   ```

   Add the folders of a workspace's other crates to `prefixes` (for example
   `"crates"`).
2. Append the project to `~/src/repowiki/sites.toml`:

   ```toml
   [[site]]
   source = "/Users/tmeade/src/<project>"
   ```

   The site id defaults to the source's parent and own folder joined by
   `--`; set `id` only when that would collide.
3. Run `make serve` in `~/src/repowiki` to collect and view it.

Documents link evidence images as `./out/<area>/<YYYYMMDD_NN_name>/...`,
relative to the repository root, so they render in repowiki from the
gitignored `out/` directory.

## Voice agents

Voice agents (such as flankr's general agent) read this file to talk about
the project, and their replies are spoken.

1. Say a plan or document by the words of its name, without its date,
   sequence number or path:
   `docs/design/20261027_04_GENERAL_AGENT_PLANNING_PLAN.md` is "the general
   agent planning plan".
2. Leave out commit hashes, line numbers and timestamps unless asked for
   them.

---

# This project: libhardline

libhardline is a Noise link between an app and a backend it has paired
with by URL, QR code or pasted string, confirmed by six words on both
sides: the wire format, sans-IO state machines for the link and pairing,
published key-vault traits, a pairing server, VPN providers, and opt-in
async adapters. It was extracted from flankr (its first user) under
flankr's plan `docs/design/20261119_02_LIBHARDLINE_EXTRACTION_PLAN.md`.

## Languages and layout

Rust, one Cargo workspace. Every crate is under `crates/`:

| Package | Holds | I/O |
| --- | --- | --- |
| `libhardline-proto` | the wire format, written with the `wire!` macro; `Profile` | none |
| `libhardline-core` | the state machines, the vault traits, the remotes list, the pasted-link reader | none |
| `libhardline-server` | the pairing server: key file, authorized keys, address choice, pairing offers | none |
| `libhardline-vpn` | the VPN providers as command-emitting state machines (`vpn-tailscale`, `vpn-bitmot`) | none |
| `libhardline-jsonrpc` | JSON-RPC 2.0 types on an app-chosen protocol number | none |
| `libhardline-tokio` | the tokio adapter | tokio |
| `libhardline-async` | the futures-io adapter | the caller's executor |
| `libhardline-files` | file-backed vault and blob store | `std::fs` |
| `libhardline` | the facade, no default features | per feature |

No crate depends on libmorph or libmobile, and no crate below the
adapters depends on an async runtime.

One more package, `libhardline-fuzz`, is in `fuzz/`, outside the
workspace (it has its own `[workspace]` table) and never published or
versioned: cargo-fuzz targets over the public API of libhardline-proto
and libhardline-core, with snow as a bare Noise responder.

## Commands for Rule 3.4

From the repository root, for each changed crate:

- `cargo fmt -p <crate> -- --check`
- `cargo clippy -p <crate> --all-targets` with no new warnings
- `cargo test -p <crate>`

For `fuzz/`, from the repository root:

- `cargo fmt --manifest-path fuzz/Cargo.toml -- --check`
- `cargo clippy --manifest-path fuzz/Cargo.toml --all-targets` with no
  new warnings
- in place of tests, `cargo +nightly fuzz run -O <target> --
  -max_total_time=20` for each changed target, ending with no crash

## Versions and tags for Rule 5

Each crate's version is `version` in its own `Cargo.toml`. Since the
workspace has more than one crate, a version commit is tagged
`<crate>-v<version>` (for example `libhardline-proto-v0.1.0`), and each
crate keeps its entries in the root `VERSIONS.md` under a heading naming
the crate. `libhardline-proto`'s version is also the wire's version.

## History before the split

The commits before this project's own were carried over from flankr with
`git filter-repo`. Plan numbers in their messages (`plan 20261022_02`
and so on) name documents in flankr's `docs/design/`, not this
repository's.

## Names

Name no app but flankr, and flankr only as the first user. Tests and
examples use the invented URL scheme `hltest` and invented hosts such as
`example.test`. The scheme `hardline`, and any scheme starting with it, is
refused by `Profile`.
