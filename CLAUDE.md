# Aditus-RS — Agent & Developer Guide

> The colony airlock: index, vet, pin, and proxy unverified HTTP-MCPs, OpenAPI 3.0 APIs,
> and skill packages so ApexOS-RS core stays lean.
> Shape: four-face workspace — `aditus` core lib + MCP + CLI + HTTP (S0–S8 shipped).
> Standalone is first-class; ApexOS-RS is a consumer, never the owner.

Bootstrapped 2026-08-21 from Launchpad-RS. House conventions:
`~/Projects/Launchpad-RS/` — load a doc from there when you need the detail behind a rule.

**Read `docs/CHARTER.md` before any non-trivial change — its decisions log (D1–D34) is
binding.** Amend it with a dated entry when a decision changes, never silently. Where the
charter and this file disagree, the charter wins.

Siblings: `../ApexOS-RS` (primary consumer, S7 plugin) · `../Occipital-RS` (polite web
eyes — do not reimplement) · `../CerebroCortex-RS` (memory — do not reimplement) ·
`../ApexOS-Enterprise` (certified connectors — different product). NVIDIA SkillSpector is
an **optional sidecar**, not a sibling and not vendored. Historical PRD: `docs/PRD.md`
(superseded by charter + design).

---

## What this is

A pure-Rust airlock for third-party capabilities that should not be compiled into agentd
or forked as first-party plugins. One stdio plugin `id=aditus`, ~10 `aditus_*` tools,
multiplexer `aditus_call`. Two-layer vetting: always-on Rust Layer A; optional SkillSpector
Layer B (`--no-llm` default). Fail-closed trust machine. Content pins freeze; leaf TLS
does not.

```
crates/
  aditus/         # core lib — types, catalog, state, Layer A, pins, SSRF, clients
  aditus-jail/    # Landlock jail (feature `jail`, off by default)
  aditus-mcp/     # MCP stdio (S6) — protocol 2024-11-05, stdout sacred
  aditus-cli/     # clap CLI (S6) — binary name: aditus
  aditus-api/     # axum REST + lean HTMX (S8) — bind 127.0.0.1:8797
docs/design.md    # THE contract
docs/CHARTER.md   # binding decisions D1–D34
docs/post-v1.md   # post-v1 plan-of-record (index, stdio jail, WASM)
BACKLOG.md        # slice ledger S0–S8 + post-v1 parking
```

Four-face workspace members: `aditus` (core), `aditus-mcp`, `aditus-cli`, `aditus-api`.
S7 lives in ApexOS-RS (PR #399). v1 e2e gates: `crates/aditus/tests/success_metrics.rs`.
Post-v1 next code: P-WASM (`tools/*.wasm`) if an author ships one; else P-Stdio
integrity-pinned fetch. Do not live-`npx`. Build `--features jail` to spawn
stdio MCP children.

---

## Locked decisions

The load-bearing summary; **`docs/CHARTER.md` D1–D34 is the binding long form.**
**Locked means locked — do not re-litigate mid-session; amend deliberately, with a date.**

- **Language**: Rust — one Cargo workspace, every binary in it
- **Name**: Aditus-RS / crate prefix `aditus`
- **Pure Rust, no C linking** where a Rust crate exists (`gix` not libgit2)
- **MCP inbound**: hand-rolled NDJSON JSON-RPC over stdio, protocol `2024-11-05`, no SDK
- **MCP outbound**: try `2025-06-18` → `2025-03-26` → `2024-11-05` (Streamable HTTP, then legacy SSE)
- **Agent surface**: small control plane + `aditus_call` multiplexer (D18) — not dynamic tools
- **Storage**: SQLite + FTS5; secrets in 0600 files, never SQLite
- **HTTP**: `reqwest` (rustls) out, `axum` in; `clap` for CLI; `serde` everywhere
- **Bind**: `127.0.0.1:8797`; no token, no listen; token file `/etc/aditus/token` 0600
- **CI from commit 0**: fmt `--check` + clippy `-D warnings` + test + build
- **rustfmt-clean baseline from commit 0** — `cargo fmt --all` freely
- **Nano-first**: FTS5 default; embeddings opt-in feature; SkillSpector optional; outbound HTTP/sidecar timeouts ≥ 30s
- **Spend gated**: Layer B LLM never auto-fires; `--no-llm` default
- **License**: MIT OR Apache-2.0 (D14)
- **No untrusted exec**: no `npx` stdio MCPs; skill scripts never auto-run (D3, D9)

---

## The playbook (the house method — read once, then live it)

Full rationale: `~/Projects/Launchpad-RS/docs/house-doctrine.md`. The nine, condensed:

1. **Contract first.** Pin the wire/API/format in `docs/design.md` before code. Code follows
   docs; a PR updates both. **Docs travel with code.**
2. **Slices, not marathons.** One branch = one reviewable slice off freshly-fetched
   `origin/main`. Never open a PR whose base is another branch.
3. **Honesty invariants.** Never a fake success. Incomplete scans are `caution` /
   `incomplete`, never a silent SAFE. Failures carry the real reason.
4. **Pure-fn test discipline.** Pure functions (state machine, sanitizer, SSRF, pin math)
   are the unit-test surface; handlers are thin I/O glue. Network behind traits.
5. **Field truth beats green CI.** A slice is done when it runs on a live node.
6. **Secrets hygiene.** Never print a key or token (CLI may show lengths/heads; MCP never).
   Never write one into a repo, a transcript, a doc, or a non-0600 file.
7. **Cerebro is the thread.** `session_recall` at start, `session_save` at milestones and end.
8. **Spend is gated.** Paid operations never auto-fire. Live-fire is André's call.
9. **Cost the failure, not the happy path.** A paid job that outlives its poll window is
   *pending*, not failed.

Plus: **ask Prefrontal first** before building anything that might already exist in the garden.

---

## Git discipline

- **Never commit to `main`.** Feature branch off freshly-fetched `origin/main`: `feat/…`,
  `fix/…`, `chore/…`, `docs/…`. One branch = one slice.
- **Ship via PR** (`gh pr create`). **Do NOT merge it yourself** — André reviews and merges,
  or explicitly tells you to. (Pre-publication bootstrap commits are the sanctioned exception.)
- **Commit format:** imperative, lowercase. End with the `Co-Authored-By` trailer.
- **Never amend a pushed commit. Never force-push.**
- **Push after every commit.** Local git is the floor of resilience.

---

## Cerebro session protocol (mandatory)

All Cerebro MCP calls use agent **FORGE** (`agent_id="FORGE"`) — memories stay isolated per project.
Grok sessions also tag `project:aditus-rs` and may use `agent_id="GROK"` for garden-wide recall.
Full tool menu: `~/Projects/Launchpad-RS/docs/cerebro-protocol.md`.

**Session START** — before touching any code:
```
session_recall(query="Aditus-RS build status step progress", agent_id="FORGE")
```

**Session END** (and at milestones on long sessions):
```
session_save(session_summary="what was built, what broke, what was learned",
             key_discoveries=[...], unfinished_business=[...],
             agent_id="FORGE", priority="HIGH")
```

**The vaults:** CLAUDE.md = lean core + pointers · `docs/gotchas.md` = invariants ·
`docs/*.md` = per-topic detail · Cerebro = session memory · git = code truth.

---

## Dev commands

```bash
cargo test --workspace
cargo fmt --all && cargo clippy --workspace -- -D warnings
cargo build --release --workspace
# After S6:
# cargo run -p aditus-cli -- system-check
# printf '%s\n' \
#   '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"t","version":"0"}}}' \
#   '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' \
#   | cargo run -q -p aditus-mcp
```

Deploy recipe (when daemonized): `~/Projects/Launchpad-RS/docs/deploy.md` —
`/etc/aditus/env` (0640 knobs, never `ADITUS_TOKEN`) and `/etc/aditus/token` (0600).

---

## Gotchas

Project invariants live in **`docs/gotchas.md`** — grep it for your subsystem **before**
modifying it. Cross-project version drift is in
`~/Projects/Launchpad-RS/docs/sharp-edges.md`.

Two that bite every project in this garden:

- **MCP stdout is sacred.** All `tracing`/log output goes to **stderr**. A stray `println!`
  corrupts the JSON-RPC stream.
- **Read the pinned crate's docs for the exact version** — not memory of an older API.

S0 seeds (from the PRD; move to gotchas when they break in the field):

- **agentd lists tools once at spawn.** Do not register `aditus_<entry>_<tool>` (D18).
- **`tool_claim.rs` rejects collisions** — the SDK "last wins" line is stale.
- **`--force` is CLI argv only.** HTTP never honors a force header. MCP has no allow.
- **Leaf SPKI does not freeze.** Only content hashes (`tools_list_hash` / spec / git tree).

---

## Docs

Load only the relevant doc when entering a subsystem — do not load all of them.

| File | Load when working on |
|------|----------------------|
| `docs/CHARTER.md` | **Binding decisions D1–D31, phases, scope fence — read before non-trivial work** |
| `docs/design.md` | **The contract** — wire format, API, schema, invariants |
| `docs/gotchas.md` | **Any subsystem change — grep it first** |
| `BACKLOG.md` | Outstanding work — slice ledger + parked items |
| `docs/PRD.md` | Provenance only — superseded by charter + design |

---

## Meta — when to update this file

- A locked decision changes → **`docs/CHARTER.md` first** (dated amendment), then the summary here
- A gotcha is discovered → **`docs/gotchas.md`**, not here
- A slice completes → tick it in `BACKLOG.md`
- A doc file is created → add a row to `## Docs`
- **Keep this file under ~250 lines / ~20 KB.** Fat goes to `docs/`; this file points.

### What never goes in CLAUDE.md or docs/*.md

- Task progress, session logs, completed-work summaries → Cerebro (`session_save`)
- Git SHAs, version pins → stale in days, belong in git history
- Commentary on what you just did → belongs in commit messages
- **Credentials of any kind** → env files (0600), never a tracked file
