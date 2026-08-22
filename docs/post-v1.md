# Aditus-RS — post-v1 plan (first three tracks)

> **Plan-of-record, 2026-08-22.** v1 (S0–S8 + PR-11) is closed. This file plans the
> three deferred tracks that were one BACKLOG bullet-list: WASM skill jail, untrusted
> stdio MCP, remote index. It does **not** amend CHARTER D1–D31 until a slice lands
> and the D-log gets a dated entry. Until then: v1 still never-exec, never-npx,
> index off.
>
> Wire/API for v1: [`design.md`](design.md). Binding decisions: [`CHARTER.md`](CHARTER.md).
> Ledger: [`BACKLOG.md`](../BACKLOG.md).

## Why these three

v1 is a **proxy + scanner**. It is explicitly **not a sandbox** (CHARTER “What it is
not”). The parked bullets mix three different products that only share a threat class
(untrusted third-party code/metadata):

| Track | v1 fence | The thing people actually want |
|-------|----------|--------------------------------|
| **P-Index** | D10 — remote indexes off, not a marketplace | “Here’s a signed list of origins. Pull, still allow by hand.” |
| **P-Stdio** | D3 — no `npx` / `uvx` / `pipx` | Run an untrusted local MCP **without** it sharing agentd’s process-trust class. |
| **P-WASM** | D9 — skill scripts never executed | Run a skill *tool* without `std::process::Command` of bash/python. |

The BACKLOG line “WASM skill-script jail (landlock/bubblewrap)” is two runtimes
glued together. This plan **un-mixes** them.

**Not in this plan** (still parked, still honest): EE unofficial-API hatch (EE repo),
session-scoped dynamic tools (ApexOS-RS / D18), Layer B LLM via colony, embeddings
ANN, OAuth2 (EE already has it), dedicated `aditus` systemd user, background pin
monitors.

## Invariants that survive

Do not reopen these to make a track “easier”:

1. **One ApexOS plugin** `id=aditus` (D4, D18). Jail children are **Aditus’s** children,
   never extra `[[plugin]]` stanzas. Upstream tools stay behind `aditus_call`.
2. **Two-phase trust** (D6). Scan never auto-`allowed`. MCP still has no `allow`.
   `--force` still CLI-only.
3. **Content pins freeze; TLS leaf does not** (D7). New kinds get a content pin
   (binary digest / wasm digest / index document hash / `tools_list_hash`).
4. **Nano-first** (D13). New runtimes are **cargo features**, off in the default
   binary. Missing jail/runtime is a stated degrade, never a fake SAFE (D15).
5. **Standalone-first** (D2). No hard Cargo dep on the ApexOS workspace. Prior art
   is `apexos-confine` (Landlock + netns, “no ApexOS deps, liftable”) — **compose
   the algorithm**, don’t pull agentd.
6. **Honesty.** A jail that isn’t applied is `sidecar`-class: persist
   `jail: missing|unsupported|error|applied`, never imply isolation you don’t have.
7. **Secrets.** Jail must not be able to `open()` `/etc/aditus/token`,
   `/etc/agentd/**`, `/var/lib/agentd/**`, other entries’ secret files, or
   `docker.sock`. `env_clear` for children. No `ADITUS_TOKEN` inherit (D8, D12, D25).

## Build order (locked recommendation)

**(a) P-Index → P-Jail crate + P-Stdio → P-WASM.**

- Index first: no new exec, D10 already described the shape, unblocks “share a
  list of origins” across the colony without a marketplace.
- Stdio second: that is the **highest-risk vector** the PRD named (`npx -y @evil/mcp`
  in the same trust class as `cerebro-mcp`). Needs the jail crate.
- WASM last: v1 already *serves* skills as text. Executing them is a new product
  surface; doing it as **WASM components** is honest. Native `python`/`bash` in
  bubblewrap is the trap (looks useful, is SkillSpector-hard, not Nano).

(b) Jail+stdio first, index later — if a live `npx` origin is blocking field use.
(c) WASM first — only if we have an author shipping `.wasm` today. We don’t.

---

## Track P-Index — remote origin list (not a marketplace)

### What it is

An **operator-enabled, off-by-default** pull of a signed-enough **list of origins**.
Each line becomes a local catalog row at `trust=discovered` and a queued scan.
Aditus still scans, the operator still `allow`s. The index never writes `allowed`
or `enabled`.

Not: payments, ratings, search-the-internet, a default URL in the binary (D10).
Not: pushing artifacts. The index does not host zips or binaries.

### Document

`aditus_index` version 1, JSON, HTTPS (D26) unless the operator set `--allow-http`
on the *index* entry (CLI-only, same as origins):

```json
{
  "aditus_index": 1,
  "publisher": "colony",
  "issued_at": "2026-08-22T00:00:00Z",
  "entries": [
    {
      "kind": "http_mcp",
      "origin_url": "https://tools.example/mcp",
      "title": "Example MCP",
      "tags": ["weather"]
    }
  ]
}
```

Kinds in v1 of the index: `http_mcp`, `openapi`, `skill` (git/https/zip URL).
`stdio_mcp` is **not** in an index document until P-Stdio exists — an index must
not tell a Nano box to spawn binaries.

Caps: reuse D27. Entry cap on the document (default 500). Unknown fields ignored.
Unknown `kind` → skip that row, persist a degrade, do not fail the whole pull.

### Pins and authenticity

**(a) HTTPS WebPKI + document SHA-256 pin** (recommended). Operator:

```
aditus index add https://example/aditus-index.json --pin sha256:…
aditus index pull
```

First pull without `--pin` stores the hash (TOFU) and prints it; later mismatch
is `pin_drift` on the **index entry**, does not mutate origin rows already
ingested. Same D7 lesson: transport authenticity ≠ content pin.

(b) minisign / SSH signature of the document, plus the pin.
(c) unsigned HTTPS, no pin — trains operators to ignore rug-pulls. Out.

Signature (b) can land as a follow-up on the same track; it is not required to
ship (a).

### Catalog shape

The index itself is a catalog entry, `kind` stays one of the three v1 kinds? **No.**
Don’t overload `http_mcp`. Add `kind=index` (schema v2) **or** store indexes in
a side table `indexes` so origin unique-keys stay clean.

**(a) Side table `indexes`** (recommended). An index is not an origin you
`aditus_call`. It has `url`, `document_sha256`, `enabled`, `last_pulled`.
Pulling inserts/updates **origin** rows (idempotent on `kind+origin_url` like
today’s add). Revoking an index does **not** revoke origins already allowed
(operator owns those rows). A later `index pull` that **drops** a line does not
auto-revoke.

(b) `kind=index` in `entries` with `aditus_call` refused (`kind_is_index`).
(c) No persistence, only `aditus add --from-index` one-shot. Loses pull/drift.

### Federation

**(a) Pull-only in this track.** Colony share = “host the JSON somewhere HTTPS
and tell nodes the pin.” Callosum gossip of the same document is a **later**
P-Index.b, not this slice.

(b) Callosum pub/sub of index docs in the same PR — couples Aditus to mesh.
(c) Nodes push their `allowed` catalogs to each other — lateral supply-chain.
Out for this track.

### Operator surface

CLI-only enable of an index (MCP cannot add an index URL — same confused-deputy
as `file://` add). MCP may `aditus_index_status` (read-only) later; v1 of the
track can be CLI-only.

`system-check`: `indexes: N configured`.

### Done when

- Default build has **no** index URL.
- Pull with matching pin enqueues scans; rows land `caution`/`quarantined`, never
  `allowed`.
- Pin mismatch freezes the index, does not silently take new origins.
- MCP cannot register an index.
- Tests: fixture JSON, pin_drift, skip-unknown-kind, D27 cap, no-network unit
  path.

---

## Track P-Jail — shared isolation crate

Stdio MCP needs this. WASM uses wasmtime as its own jail and does **not** have
to wait on Landlock. Native skill scripts, if we ever do them, reuse this crate.

### What it is

Workspace crate `aditus-jail` (feature `jail`, off by default). Linux-only
enforcement; other OS: `jail: unsupported`, refuse to spawn untrusted children
(fail closed, D11/D15).

Prior art: `~/Projects/ApexOS-RS/apexos-confine` (Landlock allowlist + netns,
liftable, no ApexOS deps). **Copy the confinement thinking** (same as D26 SSRF
copied `is_blocked_ip`). Do not take a git dep on the ApexOS workspace — Aditus
standalone-first. Forbidden-root list **extends** confine’s: add
`/etc/aditus/token`, `/etc/aditus/env` (knobs are not secrets but the child
has no business there), `/var/lib/aditus/secrets` except the **one** entry
directory we opt in, `/var/run/docker.sock`, cerebro data dirs if present.

### Profiles

| Profile | FS | Net | Who |
|---------|----|-----|-----|
| `stdio_mcp` | Landlock allowlist: binary + its node/python prefix + scratch + optional one secret file | **Needed** (the MCP talks to SaaS). Default: host net with `env_clear`. Optional netns later. | P-Stdio |
| `skill_native` | scratch + interpreter; **no** secrets dir | **Off** | Parked unless OQ-PV1 flips |
| `wasm` | wasmtime WASI preopens only | **Off** (WASI sockets not granted) | P-WASM |

Landlock does not replace a dedicated `aditus` uid. Same-uid Landlock is the
v1-of-jail (ApexOS tools worker already lives with that residual). Dedicated
systemd user stays in the **other** parking lot.

### Bubblewrap

**(a) Optional.** If `bwrap` is on PATH, stdio spawn *may* wrap as a second
layer. Missing bwrap is not a failure when Landlock applied.
(b) Require bwrap — breaks Nano images that have Landlock and no bwrap.
(c) Firejail — extra daemon, no.

`system-check`: `landlock: applied|unsupported|disabled`, `bwrap: present|absent`,
`jail_feature: compiled|not compiled`.

### Done when

- Feature-off default binary cannot spawn untrusted children (`not_compiled`).
- Feature-on + no Landlock → refuse spawn, stated degrade.
- Red-team tests: child cannot read `/etc/aditus/token` fixture, cannot open
  another entry’s secret, cannot open `docker.sock` (when present).
- No panic on kernels without Landlock (status enum, like confine).

---

## Track P-Stdio — untrusted local MCP, parented by Aditus

### What it is

New artifact kind `stdio_mcp`. Aditus **spawns and owns** the child inside
`aditus-jail` profile `stdio_mcp`. agentd still sees one plugin. `tools/list`
of the child is cached and pinned; `aditus_call` writes JSON-RPC on the child’s
stdin (MCP 2024-11-05 NDJSON, same as inbound). Disable/revoke → SIGTERM the
child.

This is how `npx` becomes survivable: **never as an agentd `[[plugin]] command`.**

### How the bits get on disk

**(a) Local path or already-extracted tree, content-hashed** (recommended first
slice). Operator:

```
aditus add ./vendor/some-mcp --kind stdio_mcp
# or
aditus add /usr/local/lib/some-mcp/server.js --kind stdio_mcp --runtime node
```

Pin: canonical command + argv + **tree/sha256 of the spawn directory** (and
interpreter major, recorded). `tools_list_hash` after first handshake, same as
HTTP MCP.

**(b) Follow-up: `npm pack` / `uvx` fetch with integrity pin** (`sha512-…` from
the lockfile), extract under D27 caps, then (a). Still no live `npx -y`.
**(c) Live `npx -y @pkg` on enable** — the PRD’s named disaster. Out.

CLI-only add for `stdio_mcp` (path ingest). MCP `aditus_add` of a path stays
`path_not_allowed`.

### Runtime allowlist

Explicit `--runtime node|python|binary`. No `npx`, no `sh -c`, no `uv run` as
the supervisor command. The supervisor is Aditus. The child argv is
`[runtime, entrypoint, ...fixed args]`. Model-supplied argv is ignored.

### Pins and drift

- Tree/binary hash mismatch → `pin_drift`, freeze, kill child, do not restart.
- `tools/list` hash mismatch on call → same as HTTP MCP (D7).
- Interpreter change (node 20 → 22) is **not** auto-ok; recorded runtime
  version is advisory in v1 of this track, pin is the tree.

### Write grant

Opaque tools, same as HTTP MCP (D31): **enable is the write grant**. MCP/HTTP
cannot set extra flags. `writes_enabled` stays an OpenAPI concept.

### Process model

One child per **enabled** `stdio_mcp` entry, pumped by `aditus-mcp` / `aditus serve`
lifetime (D13 job-runner spirit). CLI `aditus call` may spawn-for-call if no
daemon holds the child — stated, not silent. Do not orphan children on CLI
exit: drop them.

Concurrency: one in-flight `tools/call` per child unless the server documents
otherwise (assume not). Queue inside Aditus.

### Residual (say it)

A jailed MCP with network can still exfiltrate **its own** secret and any data
the model puts in args. Jail stops **host** credential theft and filesystem
wander. It is not a proof of safety (same stance as v1). SkillSpector does not
sandbox what you then run — we still scan the tree with Layer A (+ Layer B if
the pack looks like a skill).

### Done when

- `npx` / `uvx` / `pipx` as argv → refused with a real code (`untrusted_supervisor`).
- Child cannot read the token file or other secrets (jail red-team).
- `aditus_call` works; disable kills the child; pin_drift does not restart it.
- agentd `plugins.toml` still has one `id=aditus`.
- Default (no `jail` feature) refuses `kind=stdio_mcp` add.

---

## Track P-WASM — skill *tools*, not CPython in a costume

### What it is

A skill package **may** ship `tools/*.wasm` (WASI). For an allowed+enabled skill,
those exports become cached tools and `aditus_call` runs them in wasmtime
(feature `wasm`, off by default). Native `*.py` / `*.sh` in the same package
stay **scanned, never executed** (D9 holds for interpreters).

This is the honest reading of “WASM skill-script jail”: a **new dialect**, not
a magic sandbox around curl|bash.

### Why not bubblewrap-python

(a) WASM-only exec (recommended). Authors who want run-from-Aditus ship WASM.
    Skill markdown remains `aditus_skill_get`. Nano-viable, portable, no
    interpreter attack surface.
(b) bubblewrap + host python/node for `scripts/` — every SkillSpector finding
    becomes an exec gadget. Pi Python is a moving target. Out of *this* track.
(c) Never exec anything; drop this track. Valid if we decide served-text is
    enough forever.

### WASI grants

- Preopen: the skill’s **own** extracted dir, read-only, plus a per-call scratch
  (tmp, wiped).
- No sockets, no environment except a tiny allowlist (`PATH` unset).
- Fuel/epoch interruption (timeout floor 30s, same D13 class).
- Fuel memory cap (default 64 MiB).
- No host `Command`.

Pin: `tree_sha256` already exists for skills; add `wasm_sha256` per tool file.
Mismatch → freeze, do not run.

### Multiplexer

Do **not** add `aditus_skill_run` if `aditus_call` can dispatch: kind is still
`skill`, but `call_preflight` allows call when a wasm tool of that name is
cached. `kind_is_skill` remains the error for skills **without** wasm tools
(today’s behaviour). Inspect shows `runtime: wasm|none`.

### Done when

- Feature-off: wasm files are stored/scanned, `aditus_call` still `kind_is_skill`.
- Feature-on: fixture `.wasm` echoes JSON; network WASI is denied; timeout kills;
  pin_drift refuses.
- A skill with only `install.sh` still never runs it (existing metric 3 + never-exec
  test stay green).

---

## Schema / faces

- SQLite `user_version` bump when `stdio_mcp` or `indexes` lands (not before).
- MCP tool list stays **ten names** if we can help it. Index status can ride
  `aditus_inspect` / `aditus_list`. Stdio and wasm ride `aditus_call`.
- CLI grows `index add|pull|ls`, `add --kind stdio_mcp`, `system-check` jail
  lines.
- HTMX: show kind + jail/index badges; no new SPA.

## Threat residuals worth keeping in inspect JSON

| Track | Residual we will print, not paper over |
|-------|----------------------------------------|
| Index | Poisoned feed if operator skips `--pin`; dropped lines do not auto-revoke |
| Stdio | Child with net can leak **its** secret; Landlock is same-uid |
| WASM | WASI bugs / fuel misconfig; malicious wasm still gets the preopen dir |

---

## Key decisions (plan-locked, 2026-08-22)

These are the **(a)** recommendations. They become CHARTER D-entries when the
matching slice opens, not before.

| ID | Decision | Why / rules out |
|----|----------|-----------------|
| PV1 | Build order: Index → Jail+Stdio → WASM | Index has no new exec; stdio is the named high-risk vector; WASM is a new dialect |
| PV2 | Index = pull-only JSON + SHA-256 pin; off by default; no marketplace | D10; no default URL; no auto-allow |
| PV3 | Indexes live in a side table, not `kind=index` you can call | Don’t overload `aditus_call` |
| PV4 | No Callosum gossip in the first index slice | Standalone-first; mesh is a follow-up |
| PV5 | `aditus-jail` crate, feature-gated, Landlock-first, copy confine thinking | No ApexOS workspace dep; bwrap optional |
| PV6 | `stdio_mcp` is Aditus-parented, never an agentd plugin | D4 / D18 |
| PV7 | First stdio slice: local path / extracted tree, hashed. No live `npx -y` | PRD pain #2 |
| PV8 | Explicit `--runtime node\|python\|binary`. Aditus is the supervisor | No `sh -c`, no `npx` as supervisor |
| PV9 | WASM exec only for `tools/*.wasm`. Native scripts stay never-exec | D9; don’t costume CPython as a jail |
| PV10 | wasmtime WASI: no sockets, fuel timeout, feature `wasm` off by default | D13 Nano-first |
| PV11 | Fail closed if the jail feature isn’t compiled or Landlock doesn’t apply | Honesty; never fake a sandbox |

## Open questions

Locked to **(a)** in this plan. Re-open only with a dated CHARTER amendment.

**OQ-PV1 — Native skill scripts.**  
(a) Never exec. WASM dialect only. **Plan lock.**  
(b) bubblewrap python/sh later as a *separate* track.  
(c) Drop P-WASM entirely (served text forever).

**OQ-PV2 — npm/uv fetch.**  
(a) Not in first stdio slice. Integrity-pinned `npm pack` is a follow-up PR on
the same track. **Plan lock.**  
(b) Fetch in the first stdio PR.  
(c) Never fetch; path-only forever.

**OQ-PV3 — Index signatures.**  
(a) SHA-256 pin first; minisign/SSH later. **Plan lock.**  
(b) Require signatures on day one.  
(c) No pin (out).

**OQ-PV4 — Stdio network.**  
(a) Host net + `env_clear` + FS Landlock in the first slice; netns as follow-up.
**Plan lock.** (Most MCPs are useless without net.)  
(b) Netns always (harder on Nano, more correct).  
(c) No net (makes the track decorative).

---

## Slice / PR plan

All off `origin/main`, no stacks. Cook → green CI → self-merge (this repo).
ApexOS-RS changes stay André-glance-merge.

| PR | Title | Depends | Changes |
|----|-------|---------|---------|
| **PV-0** | `docs: post-v1 plan (index, stdio jail, wasm)` | — | This file + CHARTER/BACKLOG/README pointers. **This PR.** |
| **PV-1** | `feat: remote index pull + document pin` | PV-0 | `indexes` table; CLI `index add/pull/ls`; pin_drift; never auto-allow; MCP cannot add index. **This slice (D32).** |
| **PV-2** | `feat: aditus-jail Landlock profiles` | PV-0 | `crates/aditus-jail`; feature `jail`; system-check; red-team FS tests; no spawn API hooked yet. **This slice (D33).** |
| **PV-3** | `feat: kind=stdio_mcp local-path spawn` | PV-2 | New kind; handshake + pin; `aditus_call`; disable kills; refuse `npx`/`uvx`/`pipx` supervisors. **This slice (D34).** |
| **PV-4** | `feat: stdio_mcp integrity-pinned fetch` | PV-3 | Optional `npm pack` / `uvx` with digest; still no `npx -y`. **This slice (D35).** |
| **PV-5** | `feat: wasm skill tools (wasmtime WASI)` | PV-0 | Feature `wasm`; `tools/*.wasm`; `aditus_call` dispatch; native scripts still never-exec |
| **PV-6** | `feat: index minisign + optional Callosum gossip` | PV-1 | Signatures; gossip **only** if we open a mesh slice on purpose |

**Stop after PV-0 until a field need picks the next number.** Index is the
default next code slice. Stdio jumps the queue if a real `npx` origin is
blocking colony work. WASM waits on an author (us) shipping a `.wasm` tool.

---

## What “locked” means

- Agents treat this file as the post-v1 **plan-of-record**.
- D3 / D9 / D10 stay in force for **unreleased** code: do not merge stdio spawn
  or wasm exec or a default index URL “ahead of the plan.”
- The first code PR that implements a track adds a dated CHARTER D-entry
  (D32+) pointing here and restating that track’s PV* row.
- Remaining parking-lot bullets are untouched.

*Plan locked 2026-08-22. Colony field note: nodes updated minus tvpi (busy).*
