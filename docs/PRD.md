# Aditus-RS — Product Requirements Document (house-contract precursor)

| Field | Value |
|-------|--------|
| **Title** | Aditus-RS — third-party MCP / OpenAPI / skill airlock |
| **Author** | Grok Build (for André / buckster123) |
| **Date** | 2026-08-21 |
| **Status** | **Superseded by CHARTER + design (S0 stamp 2026-08-21).** Provenance only. |
| **Repo** | `~/Projects/Aditus-RS/docs/PRD.md` |
| **Launchpad** | Stamped 2026-08-21. Binding docs: [`CHARTER.md`](CHARTER.md) (D1–D31) and [`design.md`](design.md). |
| **Quality bar** | `~/Projects/OmniOcular-RS/docs/CHARTER.md` + Launchpad `scaffold/{CHARTER,design}.md` |
| **Cerebro** | Tag `project:aditus-rs`. Launchpad CLAUDE.md will stamp `agent_id="FORGE"`; Grok sessions keep `GROK`. |

> **Contract first** (Launchpad house doctrine #1). OQ-1–7 are locked to (a). After Launchpad S0, split this PRD mechanically into `docs/CHARTER.md` (D1–Dn + fence + phases), `docs/design.md` (wire/API/schema/invariants), and `BACKLOG.md` (S0–S8 + post-v1 parking). Code follows those docs. Where later docs and D1–Dn disagree, **D1–Dn win**.

---

## How this document splits after lock-in

Do not rewrite. Cut on these seams:

| Destination (post-Launchpad S0) | Take these sections |
|---------------------------------|---------------------|
| `docs/CHARTER.md` | Overview (compressed), What this is / is not, **Decisions (charter form) D1–Dn**, Phases, Deliberately out of v1, Open Questions, Amendments |
| `docs/design.md` | Proposed Design, MCP tool surface, HTTP MCP proxy, OpenAPI proxy, Skills, Catalog / SQLite schema, CLI, HTTP API, Environment, Invariants, Honest degrades, Threat model (condensed), Observability, Types |
| `BACKLOG.md` | Phases as S0–S8 checkboxes + post-v1 parking. ✅ only after field truth (doctrine #5) |
| `CLAUDE.md` | Launchpad template + **Key Decisions** one-liners. Keep ≤250 lines |
| `docs/gotchas.md` | Empty header at S0; first invariants copied from **Invariants** as they are proven in the field |
| **ApexOS-RS** `docs/aditus.md` + `config/plugins.toml` comment + `config/policy.toml` seeds | **ApexOS integration** (S7 is a **separate-repo PR**, like `docs/occipital.md` / `docs/imaginarium.md` / `docs/sonus.md`) |
| This file | Historical provenance (OmniOcular pattern: `docs/PRD-draft.md`). After split, design+charter supersede |

---

## Overview

ApexOS-RS core stays lean: locally-running siblings (Cerebro, Occipital, Imaginarium, Sonus, …) plus stock `apexos-tools`. The garden will keep discovering useful **third-party** HTTP-MCPs, OpenAPI services, and skill/procedure packages that should **not** be compiled into agentd, forked as first-party plugins, or confused with ApexOS-Enterprise **certified** connectors.

**Aditus** (Latin: approach, entrance, access, right of entry) is the vestibule: a standalone four-face Rust app that **indexes, vets, pins, and proxies** unverified third-party capabilities. The agent never talks to those origins. Aditus is the only process that holds upstream URLs and secrets and makes the outbound call. ApexOS sees **one** stdio MCP plugin `id = "aditus"` with a **small** namespaced control plane; upstream tools are invoked through a multiplexer (`aditus_call`), not dumped into agentd’s flat tool map.

Vetting is two-layer and **honest**: Layer A is always-on pure Rust (Nano). Layer B is NVIDIA SkillSpector as an **optional sidecar** (`--no-llm` default). Incomplete scans are first-class states. Aditus never claims “safe” from a static-only or sidecar-absent scan. It is **best-effort defense in depth, not a sandbox, not a proof of safety.**

---

## Background & Motivation

### Current state

- agentd is **not** a full MCP client. It speaks exactly `initialize`, `notifications/initialized`, `tools/list`, `tools/call` over newline-delimited JSON-RPC, protocol **`2024-11-05`**. Source: `~/Projects/ApexOS-RS/docs/sdk/02-mcp-plugins.md`, `agentd/crates/plugins/src/mcp.rs` (`PROTOCOL_VERSION = "2024-11-05"`). **No HTTP MCP in agentd today.**
- Tool registry is a flat `HashMap<String, PluginId>` filled **once at plugin spawn**. A plugin added mid-session is visible on the **next turn**, not the in-flight one. `gather_tools` (`agentd/crates/agentd/src/main.rs`) reads the in-memory map; it does **not** re-`tools/list` live plugins each turn.
- Name collisions are no longer last-write-wins. `claim_tool_name` in `agentd/crates/plugins/src/tool_claim.rs` **rejects** duplicates and reserved virtual/cerebro/tools/occipital/imaginarium/sonus names. (The SDK prose still says “last plugin wins”; the **code** is first-come + reserved-owner. Aditus designs against the code.)
- Sibling pattern is proven: Occipital (default-on MCP child), Sonus (opt-in MCP child, key in `/etc/sonus/env`), Imaginarium (opt-in **daemon** holding `XAI_API_KEY`, MCP child holds only LAN token). Finding 11: `spawn_plugin` `env_clear` + `plugin_child_env` (`agentd/crates/plugins/src/plugin_env.rs`). **INSTALLED ≠ ACTIVE.**
- `http_fetch` already has a serious SSRF stack (`ssrf_guard`, `is_blocked_ip`, `PublicOnlyResolver`, per-redirect `http_fetch_hop_ok`) in `tools/crates/apexos-tools/src/tools.rs`. Aditus **copies that confinement thinking** and then **tightens** it (default-deny host allowlist per entry).
- ApexOS-Enterprise is a **different product**: certified first-party connectors, SSO, CCR, vault, digest-pinned binaries (`~/Projects/ApexOS-Enterprise/CHARTER.md`, `docs/connector-catalog.md`). Its OpenAPI beachhead already uses a multiplexer (`openapi_list_ops` / `openapi_call` / `openapi_health` in `connectors/openapi/src/main.rs`) — prior art for `aditus_call`, **not** a license to merge the two.
- NVIDIA SkillSpector (Apache-2.0, Python 3.12+, ~367 commits, public 2026-08): 70 patterns / 17 categories; `--no-llm` keeps contents local; exit 0 if score ≤ 50, 1 if >50, 2 error; JSON fields include `risk_assessment.recommendation`, and the MCP tool reports `scan_mode` / `llm_used` / `safe_to_install`. HTTP MCP transport has **no auth**. Research cited: 26.1% of skills vulnerable, 5.2% likely malicious. **It does not sandbox anything you install anyway.**

### Pain points

1. Every new third-party API tempts a new `[[plugin]]` and a bigger ApexOS core / policy.toml.
2. `npx -y @evil/mcp` is the highest-risk vector (foreign code in the same process-trust class as `cerebro-mcp`).
3. Skill packages (`SKILL.md`) are prompt-injection payloads with a README. Copying them into soul/skills dirs is **MP1** (persistent context injection).
4. HTTP MCP `tools/list` descriptions are a documented poisoning surface (SkillSpector TP1–TP4).
5. Rug-pulls: a scanned origin later changes **tools/list, git tree, or OpenAPI spec**. TLS leaf rotation is **not** a rug-pull (Let’s Encrypt ~60–90 days) — WebPKI is the authenticity check; leaf SPKI is advisory (`tls_changed`).
6. Paid LLM “semantic scans” must not auto-fire (doctrine #8). SkillSpector’s **CLI default** LLM provider is `nv_build` (build.nvidia.com, DeepSeek-class model). `api.deepseek.com` appears on their **batch scanner**, not the CLI default. We never select either: Layer B always passes `--no-llm` unless spend-gated.

---

## Goals & Non-Goals

### Goals (v1)

1. **Index** third-party HTTP-MCPs, OpenAPI **3.0** APIs (3.1 best-effort degrade), and skill/procedure packages in a local SQLite catalog (DB is truth).
2. **Vet** every artifact with Layer A always, Layer B when present, with honest incomplete states.
3. **Enable a small named catalog set** (the airlock / enabled set) into the agent’s surface without exploding `tools/list`. (Do not call this “Launchpad” — that name is the garden bootstrap tool.)
4. **Proxy** calls with pinning, auth injection, SSRF, sanitization, rate limits, and an audit log.
5. **Revoke / freeze** on drift, new findings, or operator command — fail-closed.
6. **Standalone-first**: CLI + MCP work with zero ApexOS. ApexOS is the richest consumer, never the owner.
7. Keep **ApexOS-RS core lean**: one plugin id, ~10 namespaced tools, no per-API crate.

### What this is

Aditus-RS is the colony’s **airlock** for unverified third-party MCP / API / skill powers: catalog, scanner, pin store, secret injector, and egress proxy behind MCP, CLI, and optional HTTP. Garden name = vestibule; crate prefix `aditus`.

### What it is not (scope fence)

Be OmniOcular-sharp. Each line is a future-session argument already lost:

- **Not an agent runtime / soul / agentd.** No turn engine, no policy.toml of our own for ApexOS tools, no evolution applier.
- **Not Occipital-RS.** Occipital owns polite web fetch, reader-mode, decaying page cache (`web_search` / `web_fetch` / …). Aditus may *call* an origin that happens to be an HTTP MCP; it does not grow a general reader.
- **Not CerebroCortex-RS.** No episodic memory, no procedures store, no dream. Scan reports live in Aditus’s SQLite, not Cerebro (operators may `remember` separately).
- **Not ApexOS-Enterprise connector runtime.** EE = certified, digest-pinned, vault, SSO/SCIM/CCR, catalog_only_plugins. Aditus = unverified third-party airlock. v1 has no SSO, no SCIM, no CCR. A later EE *escape hatch* for unofficial APIs is post-v1 and stays in the EE repo.
- **Not a rewrite of SkillSpector.** Do not vendor their source. Do not reimplement the 70-pattern engine in Rust for v1.
- **Not a skill marketplace.** No payments, no public ratings, no remote index on by default.
- **Not untrusted local MCP binary execution.** No `npx` / `uvx` / `pipx` / random stdio MCP binaries in v1.
- **Not automatic promotion of third-party tools into ApexOS core.**
- **Not general-purpose DLP** for the whole colony.
- **Not a sandbox.** Best-effort screening. Skills’ bundled scripts are **never auto-executed**. WASM jail is post-v1.
- **Not Imaginarium / Sonus / OmniOcular.** Do not grow gen/TTS/media tools here.

---

## Personas

| Persona | Surface | Job |
|---------|---------|-----|
| **Operator** (André / node owner) | CLI primary; HTMX catalog (S8) if enabled | Discover, scan, read the card, allow/enable, inject secrets, revoke, `system-check` |
| **Agent** (APEX, Grok, Hermes, Claude Code, Codex, …) | MCP stdio (`aditus-mcp`) | Search catalog, inspect, add (Ask), call already-enabled tools, fetch sanitized skill body |
| **Other systems** | HTTP API (`aditus serve`) | Same control plane over REST; **Bearer required on mutating routes even on loopback**; no token, no listen |

---

## Jobs to be done

1. **Discover / index** a URL, git repo, zip, directory, or OpenAPI file into the local catalog.
2. **Vet before any prompt or network use** — Layer A always; Layer B optional; never silent skip sold as safe.
3. **Enable a small named set** (the enabled catalog) after operator `allow`.
4. **Proxy** with pinning, auth injection, SSRF, sanitization, rate limits, audit.
5. **Revoke / freeze** on drift, new findings, or operator will.

---

## Key Decisions

Load-bearing summary. Binding long form is **Decisions (charter form)** below. Do not re-litigate mid-session; amend with a date.

| # | Decision | Rationale |
|---|----------|-----------|
| D1 | Name **Aditus-RS**, crate prefix `aditus` | Garden biological/architectural metaphor; Latin vestibule/airlock |
| D2 | **Standalone-first four-face**; ApexOS is a consumer | Launchpad `docs/stack.md`; OmniOcular D3/D5 |
| D3 | v1 artifacts: **HTTP MCP, OpenAPI 3.0 (3.1 best-effort), skills**. No untrusted stdio MCP binaries | Highest-risk vector; same trust class as cerebro-mcp |
| D4 | **Airlock topology** — one plugin `id="aditus"`; agent never talks to origins | Confused-deputy containment |
| D5 | **Two-layer vetting**: Rust Layer A always; SkillSpector Layer B optional sidecar | Nano-first; do not rewrite 70 patterns |
| D6 | Two-phase **allow then enable**; scan never auto-`allowed`; MCP has no allow; `--force` is CLI argv only; **unfreeze = enable after clean rescan** | Operator is the human gate; Nano sidecar-missing lands in `caution` |
| D7 | **Content hashes freeze** (`tools_list_hash` pre-sanitize, spec, git/tree). WebPKI required. Leaf SPKI is TOFU advisory (`tls_changed`), does **not** freeze | Rug-pull vs cert rotation |
| D8 | Secrets only in **0600 files**; schemas never contain them; inject at egress | Doctrine #6; Imaginarium/Sonus isolation |
| D9 | **No untrusted code execution** in v1 | HTTP MCP is *their* process; OpenAPI is our client; skills are text |
| D10 | **Local SQLite catalog is truth**; remote indexes opt-in off | Supply chain; not a marketplace |
| D11 | **Fail-closed egress** + SSRF (copy ApexOS `http_fetch`) + audit | Default deny except pinned host |
| D12 | ApexOS **opt-in sibling** (Occipital/Imaginarium/Sonus). v1 MCP+CLI **without** a required daemon | Sonus key-file pattern, not Imaginarium daemon, for v1 |
| D13 | **Nano-first**: FTS5; embeddings optional feature; **outbound HTTP/sidecar timeouts ≥ 30s** (not a 5s socket). **Runner per face** (CLI pumps unless `--async`; MCP/serve pump the queue) | Pi Zero 2W |
| D14 | License **MIT OR Apache-2.0**; sidecar stays NVIDIA Apache-2.0 | Dual, garden-common; do not relicense SkillSpector |
| D15 | **Scan honesty** — incomplete is a state; never collapse sidecar-missing into SAFE | Doctrine #3 |
| D16 | **Not EE connectors** | Different trust and buyer |
| D17 | **Four crates** (`aditus`, `aditus-mcp`, `aditus-cli`, `aditus-api`), not Callosum one-binary | Core is large; faces stay thin. CLI `aditus serve` may call `aditus_api::run()` |
| D18 | Agent surface = **small control plane + `aditus_call` multiplexer**, not dynamic `aditus_<entry>_<tool>` | agentd cannot hot-reload `tools/list` without plugin restart; `tool_claim` rejects collisions; EE OpenAPI already multiplexes |
| D19 | **Secret values never in SQLite** (no sqlcipher in v1) | Sidecar files 0600; DB holds metadata only |
| D20 | Inbound MCP **`2024-11-05` stdio**; outbound try **`2025-06-18` → `2025-03-26` → `2024-11-05`** (Streamable HTTP then legacy SSE) | Match agentd inbound; speak modern HTTP MCP outbound |
| D21 | ApexOS add-on is **opt-in** (`--aditus` / `APEXOS_ADITUS=1`), **not** default-on like Occipital | Third-party airlock is a choice; empty catalog is still a valid install |
| D22 | **Do not vendor** SkillSpector; MCP/PATH uses `skillspector` CLI; **Docker is CLI-only** (never `docker.sock` on `agentd`); never bind their unauthenticated HTTP MCP | HTTP MCP has no auth; `agentd` in group `docker` is a privilege escalation |
| D23 | **`--no-llm` is the only default Layer B path**; LLM semantic scan is operator-explicit spend | Doctrine #8; SkillSpector CLI default LLM is `nv_build` (not api.deepseek.com); we never pass through that default |
| D24 | Lean **HTMX catalog is v1 S8**, not a ship-blocker for MCP+CLI | Operator gate is a human job; keep Askama/maud + HTMX, no SPA |
| D25 | Bind **`127.0.0.1:8797`**. **No token, no listen**. Token file `/etc/aditus/token` 0600 (not in env). Bearer even on loopback | Garden ports: 8791 Imaginarium, 8795 OmniOcular, 8796 Hexopsis, 8787 agentd, 8788 Callosum |
| D26 | HTTPS-only egress by default; RFC1918/loopback/link-local **blocked** unless `ADITUS_ALLOW_PRIVATE=1` **and** per-entry exception | Copy `is_blocked_ip`; Aditus is stricter than civilian `http_fetch` Open mode |
| D27 | Ingest caps **tighter than SkillSpector**: 32 MiB / 5_000 zip members (env-overridable up to their 100 MiB / 10k) | Nano disk; zip bombs |
| D28 | **Never auto-copy** skills into ApexOS soul or skills directories | MP1 persistent injection |
| D29 | CI + rustfmt-clean from **commit 0** | Launchpad stack; ApexOS paid for a dirty baseline |
| D30 | Compose with siblings; **Ask Prefrontal first**; do not reimplement Occipital/Cerebro/EE | Doctrine unnumbered; Prefrontal status 2026-08-21: Aditus empty |
| D31 | OpenAPI **`writes_enabled` is CLI-only**; HTTP MCP **enable is the write grant** (tools opaque) | EE `OPENAPI_EXECUTE_WRITE`; `aditus_call=allow` stays because this extra gate exists |

---

## Decisions (charter form)

> **The log below is BINDING.** Amend with a dated entry; never silently. Where this document and the code disagree, one of them is a bug — say which. Where a later doc and D1–Dn disagree, **D1–Dn win**.

- **D1 — Name is Aditus-RS (2026-08-21).** Crate prefix `aditus`; binaries `aditus` (CLI), `aditus-mcp`, `aditus-api`. *Why:* garden convention is biological/architectural (Occipital, CerebroCortex, Callosum, Prefrontal, Limen, OmniOcular). *Aditus* = vestibule / right of entry. *Rules out:* marketplace names (“ForgeHub”, “SkillStore”), “MCP Proxy” as the product name.

- **D2 — Standalone-first four-face (2026-08-21).** Workspace: `aditus` (core lib) · `aditus-mcp` · `aditus-cli` · `aditus-api`. **Core owns policy, parsers, SQLite, and clients behind traits** (same Occipital/Cerebro practice). Faces do not reimplement. Process spawn for Layer B lives in core’s `scan_b` adapter. ApexOS-RS is a consumer, never the owner. Other harnesses (Grok, Hermes, Claude Code, Codex) use CLI/MCP/HTTP with zero ApexOS. *Why:* Launchpad `docs/stack.md`; OmniOcular D3/D5. *Rules out:* Aditus as an ApexOS workspace member; “only works on a kiosk”; stuffing axum/clap/MCP dispatch into core; a pointless S1 argument that rusqlite “violates no I/O glue”.

- **D3 — Three artifact kinds in v1 (2026-08-21).** (1) remote **HTTP MCP** (Streamable HTTP and legacy SSE); (2) **OpenAPI 3.0 guaranteed**, 3.1 best-effort (`spec_dialect=3.1_unsupported` → `quarantined`, not a panic); (3) **skill/procedure packages** (`SKILL.md` + supporting files) from git/url/zip/dir. *Never* install untrusted local stdio MCP binaries (`npx`/`uvx`/`pipx` random packages) in v1. Skills’ bundled scripts are scanned and **never auto-executed**. *Why:* stdio MCP binaries share process-trust class with `cerebro-mcp` under agentd; crates.io `openapiv3` is a 3.0 model. *Rules out:* “just wrap the npm MCP”; auto-running skill scripts; treating 3.1 as a v1 parser guarantee.

- **D4 — Airlock topology (2026-08-21).** The agent never talks to third-party origins. Aditus is the only process that holds upstream URLs and secrets and makes the outbound call. ApexOS sees **one** stdio MCP plugin `id = "aditus"`. *Why:* confused deputy; secret isolation; one restart domain. *Rules out:* agentd HTTP-MCP client in v1; per-origin `[[plugin]]` stanzas; leaking upstream URLs into tool schemas as live call targets for the model to `http_fetch`.

- **D5 — Two-layer vetting (2026-08-21).** Layer A = always-on pure Rust: ingest limits, sanitization, SSRF, pin math, and the **v1 finding catalog** in *Layer A finding table* (TP1/TP2/hidden_payload/SC2/has_executable_scripts/ingest_limit/openapi_callbacks_present/auth_unsupported/ssrf_server). Layer B = optional SkillSpector sidecar for deep skill/package scans (AST, YARA, OSV, TP4 LLM). *Why:* Nano has no Python; SkillSpector is 70 patterns we will not rewrite. *Rules out:* claiming Layer A is equivalent to SkillSpector; linking CPython; vendoring their tree; inventing a private detector set that fights Layer B IDs.

- **D6 — Two-phase trust machine, fail-closed (2026-08-21).** States: `discovered | scanning | quarantined | caution | allowed | denied | revoked`. Overlays: `enabled`, `frozen`, `writes_enabled`. **Scan never auto-`allowed`.** First scan and rescan of `caution`/`quarantined`: Layer A clean including sidecar missing → **`caution`**. HIGH/CRITICAL or Layer B `DO_NOT_INSTALL` (any `prior_trust`) → **`quarantined`**, `enabled=0`. **Rescan of `allowed`:** trust **stays `allowed`** on a clean landing; `frozen=1` until unfreeze `enable`. MCP `aditus_scan` on `allowed+enabled` is refused (`already_enabled`); CLI `--refresh` only. CLI/API `aditus allow` sets `trust=allowed`. **MCP has no allow tool.** HTTP mutating routes (including `allow`) require Bearer **even on loopback** (D25). `aditus enable` requires `trust=allowed` and secrets if required. **Unfreeze:** `enable` while `frozen` and pins still mismatch → error `pin_drift` (CLI `--refresh` first); `enable` while `frozen` after a clean rescan stored new pins → `enabled=1`, **`frozen=0`**. `--force` is **CLI argv only** and is **allow+enable from `quarantined`**, audited (`actor=cli`). HTTP **never** honors `X-Aditus-Force`. **INSTALLED ≠ ACTIVE**: cataloged ≠ enabled. The **transition table is the contract** (no hedges). *Why:* Imaginarium/Sonus INSTALLED≠ACTIVE; Nano without Python must not need `--force` for every skill; doctrine #3. *Rules out:* auto-allow on SkillSpector SAFE; MCP enable from `caution`; HTTP force header; yolo/`run_command` `curl` to loopback `/allow`; MCP demoting `allowed` via `aditus_scan`; a policy allowlist file that bypasses HIGH (none in v1).

- **D7 — Content-addressed pins freeze; TLS leaf does not (2026-08-21).** Skill = git SHA + tree hash. HTTP MCP = origin URL + **pre-sanitize** canonical `tools/list` hash. OpenAPI = spec SHA-256 of normalized bytes + resolved server URL. **Only** `tools_list_hash` / `spec_sha256` / `git_sha` / `tree_sha256` mismatch auto-sets `frozen=true` and blocks proxy (`pin_drift`). TLS: **WebPKI (rustls) required**; leaf SPKI SHA-256 is **TOFU advisory** — change logs `tls_changed` and does **not** freeze. Sanitizer version is stored on the scan row; sanitizer changes must not mass-freeze origins. Pin on first successful `tools/list` **inside the same scan transaction** (TOCTOU). *Why:* Let’s Encrypt/Cloudflare rotate leaf keys every 60–90 days; mixing that with rug-pull trains operators to `--force` blindly. Rug-pull is a **content** change. *Rules out:* leaf SPKI as a freeze pin; hashing `tools/list` *after* sanitization.

- **D8 — Secret isolation (2026-08-21).** Upstream API keys live in `/var/lib/aditus/secrets/<entry_id>` (0600, dir 0700). Dev: `$ADITUS_HOME/secrets/` or XDG. **`/etc/aditus/env` is knobs only — never `ADITUS_TOKEN`.** HTTP Bearer lives in **`/etc/aditus/token`** (D25). Tool schemas never contain secrets. **MCP inspect:** `auth: "configured" | "missing" | "none"` — **no head/len**. **CLI inspect** may show `len=N head=ab…` (doctrine #6). Aditus injects Authorization/header/query at egress. Compare `ADITUS_TOKEN` with `subtle`. *Why:* doctrine #6; public CLAUDE.md history already leaked an SSH password once. *Rules out:* secrets in git, CLAUDE.md, tool schemas, logs, SQLite rows; MCP returning secret heads; stuffing the HTTP token in the agentd-readable env file.

- **D9 — No untrusted code execution (2026-08-21).** HTTP MCP is *their* remote process. OpenAPI is our `reqwest` client. Skills are sanitized text/procedures served into agent context via `aditus_skill_get`, not executed. WASM sandbox for skill scripts is **post-v1**. *Why:* v1 security budget is proxy+scan, not a jail. *Rules out:* `std::process::Command` of skill scripts; downloading and running installer snippets.

- **D10 — Catalog (2026-08-21).** Local SQLite + FTS5 is source of truth. v1 ingest: add-by-URL, add-by-git, add-by-OpenAPI-file-or-URL, add-by-zip, add-by-dir. Optional remote indexes are operator-enabled, **off by default**. Not a marketplace (no payments, no public ratings). *Why:* supply-chain; a default remote index is an unvetted feed. *Rules out:* shipping a public Aditus index URL in defaults.

- **D11 — Fail-closed egress (2026-08-21).** Default deny except the entry’s pinned host(s) after allow. SSRF guard including redirect hops — copy ApexOS `http_fetch` / `ssrf_guard` / `PublicOnlyResolver` / `http_fetch_hop_ok` (`apexos-tools/src/tools.rs`). Rate limits per entry + global. Audit log of every proxied call. *Why:* Aditus is a confused deputy with more privilege than the artifact. *Rules out:* “SSRF only on the first URL”; open-world fetch from model-supplied URLs inside `aditus_call`.

- **D12 — ApexOS integration pattern (2026-08-21).** Sibling like Occipital/Imaginarium/Sonus: opt-in `--aditus` / `APEXOS_ADITUS=1`, append `[[plugin]]` seed-if-absent to `/etc/agentd/plugins.toml`, **INSTALLED ≠ ACTIVE** for *entries* (the plugin itself may register with an empty catalog — control-plane tools remain useful). Upstream secrets live in `/var/lib/aditus/secrets/`. MCP child **self-loads** `/etc/aditus/env` (Sonus pattern: `root:agentd` **0640** so the `agentd` uid can read **knobs**). **Self-load skips `ADITUS_TOKEN` even if stuffed in that file.** `env_clear` + **no** `extra_inherit` of provider keys or `ADITUS_TOKEN` for `id="aditus"`. v1 MCP+CLI work **without** a long-running daemon; `aditus serve` is the HTTP/HTMX face. *Why:* Sonus proved self-load; the HTTP token must not be uid-`agentd` readable (Issue 3 / confused deputy). *Rules out:* requiring `aditus.service` on a Pi for MCP; putting keys or `ADITUS_TOKEN` in `[plugin.env]` or in `/etc/aditus/env`.

- **D13 — Nano-first (2026-08-21).** FTS5 catalog search; embeddings **optional cargo feature** (off in default build, Occipital rule). SkillSpector optional. **Never assume keys or Python present.** **Timeout rule:** the 30s floor applies to **outbound HTTP and sidecar** timeouts (`ADITUS_UPSTREAM_TIMEOUT_SECS`, `ADITUS_SPECTOR_TIMEOUT_SECS`). Do **not** set `reqwest` to 5s. Layer A **CPU after bytes are local** should usually finish in seconds; that is a CPU budget, not a socket timeout. **Job runner per face:** CLI `add`/`scan` **pumps `scan_jobs` in-process** until a terminal landing (`caution`/`quarantined`/`allowed`) unless `--async` (then honest `ingest: queued` and print `run aditus serve` or `aditus scan`). MCP `aditus_add`/`aditus_scan` **enqueue and return immediately**; the stdio child pumps the queue for process lifetime. `aditus serve` pumps the same queue. No orphaned `queued` rows when the operator only has the CLI. *Why:* Launchpad tiers; Pi Zero 2W; standalone-first. *Rules out:* ONNX in the default binary; 5s HTTP timeouts; “scan requires GPU”; blocking a 32 MiB `gix` clone inside one **MCP** turn; CLI `add && allow` with no runner.

- **D14 — License MIT OR Apache-2.0 (2026-08-21).** Dual license. SkillSpector sidecar remains NVIDIA Apache-2.0; we do not relicense or vendor it. Launchpad’s `new-rs-project.sh` currently stamps workspace `license = "MIT"` — **amend the stamped `Cargo.toml` in S0** to `MIT OR Apache-2.0`. *Rules out:* GPL for core; copying SkillSpector files into this repo.

- **D15 — Scan honesty (2026-08-21).** Incomplete scans are first-class. `scan_mode`: `rust_static | skillspector_static | skillspector_llm`. Persist `sidecar: present|missing|error|queued`, `llm_used: bool`. **`safe_to_install` is scanner-only** (`true`/`false`/`null`) — NVIDIA’s field, or `null` when Layer B did not run. **Never** fold the operator gate into it. Operator gate is `trust=allowed`. Recommendation stays `safe|caution|do_not_install|incomplete`. **Never** collapse “sidecar missing” into SAFE. *Why:* doctrine #3; inspect must be able to report SkillSpector honesty without looking like a failed scan. *Rules out:* UI badge “safe” on Layer A only; `safe_to_install: false` meaning “operator has not allowed yet”.

- **D16 — Not EE connectors (2026-08-21).** ApexOS-Enterprise certified connectors stay in EE (SSO, SCIM, CCR, vault, digest-pinned binaries, `catalog_only_plugins`). Aditus may later be an EE *escape hatch* for unofficial APIs; **v1 has no SSO/SCIM/CCR**. *Why:* different buyer, different trust. *Rules out:* merging Aditus into `ApexOS-Enterprise/connectors/`; calling Aditus “certified”.

- **D17 — Four crates, not Callosum one-binary (2026-08-21).** Callosum is a small mesh shim; one binary with subcommands fits. Aditus core (catalog, scanners, HTTP MCP client, OpenAPI, skills, SSRF, pins) is Cerebro/Occipital-sized. Faces stay thin adapters. `aditus-cli` may call `aditus_api::run()` for `aditus serve` so operators have one typed command; the **crates still exist**. *Rules out:* stuffing axum + clap + MCP dispatch into `crates/aditus`.

- **D18 — Multiplexer `aditus_call`, not dynamic tool registration (2026-08-21).** agentd lists tools at spawn (`Supervisor::spawn_plugin` → `list_tools` once). HotReload **kills** the plugin (`supervisor.rs` `SupervisorCmd::HotReload`) and is an ApexOS evolution, not an Aditus API. `claim_tool_name` rejects collisions. Dumping N upstream tools into the root list bloats the model context (agentd dumps every `tools/list` entry into the model). EE OpenAPI already multiplexes (`openapi_call`). Session-scoped dynamic tools are an **ApexOS-RS follow-up**, not Aditus core. *Rules out:* `aditus_<entry>_<tool>` in v1; Aditus triggering HotReload.

- **D19 — Secrets as 0600 sidecar files, not SQLite (2026-08-21).** Prefer files over sqlcipher. SQLite holds `secret_id`, `auth_scheme`, `configured`. Values never enter the DB, backups of the DB are non-secret. *Rules out:* sqlcipher as a v1 dependency; secrets in FTS5.

- **D20 — Protocol split (2026-08-21).** **Inbound** (agentd / any stdio host): hand-rolled newline-delimited JSON-RPC, protocol `"2024-11-05"`, no SDK, stdout sacred. Lift skeleton from `CerebroCortex-RS/crates/cerebro-mcp/` (`transport.rs` frame cap 32 MiB, parse isolation). Tool names **`aditus_*`**. **Outbound** HTTP MCP: try `protocolVersion` **`2025-06-18` → `2025-03-26` → `2024-11-05`**. Streamable HTTP first (POST JSON-RPC, `Accept: application/json, text/event-stream`, session header, `MCP-Protocol-Version` on subsequent requests); legacy HTTP+SSE is a **two-endpoint** dance (GET `/sse` → `endpoint` event → POST to that URL), not “same POST with GET fallback”. Persist negotiated version in `pins.negotiated_mcp`. **Out of v1:** OAuth resource-server / RFC 8707, elicitation, JSON-RPC batching. Bearer from Aditus secret store is the only outbound auth. Spec writeups mentioning **2025-11-25** are **unverified against garden code** — not in the v1 try-list until a fixture proves a server we care about. *Rules out:* MCP Rust SDK; Content-Length framing on stdio; assuming agentd will speak Streamable HTTP.

- **D21 — Opt-in ApexOS add-on (2026-08-21).** `--aditus` / TUI add-on / `APEXOS_ADITUS=1`, persisted in `install.conf` like Sonus/Imaginarium. **Not** Occipital’s default-on. Best-effort clone/build; failure warns and continues. Plugin append is anchored-grep idempotent on uncommented `id = "aditus"`. Registering the plugin with an empty catalog is OK (unlike Sonus, which would hand the agent 16 “no key” tools). *Rules out:* silently adding Aditus to every node.

- **D22 — SkillSpector is a sidecar, invoked as CLI (2026-08-21).** `skillspector scan <path> --no-llm --format json` with a documented timeout (≥30s, default **120s**). **MCP `aditus_scan` uses the `skillspector` binary on PATH** (`ADITUS_SKILLSPECTOR=auto|cli|off`). **Docker is CLI-only** (`aditus scan --docker`): the MCP child runs as `agentd` and must not need `docker.sock`. There is **no published Docker Hub image** — `system-check` reports whether a **local** `skillspector` image exists after `docker build -t skillspector` from NVIDIA’s Dockerfile, and never assumes Hub. **Do not** call `skillspector mcp --transport http` (no auth; local paths rejected). **Do not** vendor source. If binary missing: `sidecar: missing`, degrade stated. *Rules out:* pip-installing SkillSpector as a Rust build-dep; putting `agentd` in group `docker`; treating their HTTP MCP as an internal bus.

- **D23 — Spend-gated Layer B LLM (2026-08-21).** Default Layer B is `--no-llm`. `skillspector_llm` requires explicit operator flag (`aditus scan --llm` / API `llm: true`) **and** `ADITUS_ALLOW_SPEND=1` (or confirmed CLI prompt). Tests mock sidecar. Live-fire is André’s call. SkillSpector’s **CLI default** `SKILLSPECTOR_PROVIDER` is `nv_build` (build.nvidia.com, bundled DeepSeek-class model). `api.deepseek.com` is their **batch-scanner** cheap option, not the CLI default. We never pass through either default because we always pass `--no-llm` unless spend-gated. House “do not use api.deepseek.com” is thereby honored. *Rules out:* auto LLM on `aditus_add`; selecting `nv_build` or DeepSeek without an explicit operator spend.

- **D24 — HTMX catalog in v1 as S8 (2026-08-21).** CLI+MCP ship without it. S8 adds `aditus serve` REST + lean Askama/maud + HTMX catalog (list/inspect/scan/**allow**/enable/revoke). No SPA. **No HTTP `--force`.** If S8 slips, v1 is still MCP+CLI. Independent of S7 after S6. *Why:* D6 is a human job; SSH-only vetting is real friction; OmniOcular D12 proved cheap HTMX. *Rules out:* React/Vue; blocking S6 on a dashboard; `X-Aditus-Force`.

- **D25 — Bind `127.0.0.1:8797`; no token, no listen; token file split (2026-08-21).** Env `ADITUS_BIND`. **`aditus serve` refuses to listen without a token, including `127.0.0.1`.** Token lives in **`/etc/aditus/token`** (dev: `$ADITUS_HOME/token`) — **0600**, owner = serve uid (operator/root), **not** `agentd`. **Never** in `/etc/aditus/env`. If missing at first serve, **mint** from `/dev/urandom`, write that file, print the value **once** to stderr, thereafter length/head only. Mutating HTTP + catalog GET require `Authorization: Bearer` compared with `subtle`, **even on loopback**. GET `/health` unauthenticated. Token in query string forbidden. HTMX sends the header. MCP self-load **does not read** `/etc/aditus/token` and **skips** `ADITUS_TOKEN` in env. `system-check` reports token `configured` by **stat** (exists, mode 0600, size>0) without the `agentd` uid opening it — if this uid can read the file, that is a **misconfiguration**. *Why:* loopback `/allow` plus a uid-`agentd`-readable token is the same confused-deputy as `X-Aditus-Force`. *Rules out:* `0.0.0.0` without token; stuffing `ADITUS_TOKEN` in `/etc/aditus/env`; colliding with 8791/8795/8796/8787/8788.

- **D26 — HTTPS-only, public-IP egress by default (2026-08-21).** Scheme `https` required unless operator sets per-entry `allow_http` (still SSRF-checked). `is_blocked_ip` ranges blocked (loopback, link-local incl. `169.254.169.254`, RFC1918, IPv6 ULA/link-local, IPv4-mapped). `ADITUS_ALLOW_PRIVATE=1` **plus** a per-entry exception is required for a LAN MCP. Per-entry flags are **CLI-only**: `aditus add --allow-http --allow-private` and `aditus entry patch`. MCP/HTTP have no such fields. SSRF before enqueue uses the flags for that insert. Mixed public+private DNS answers fail closed (ApexOS `vetted_socket_addrs`). *Rules out:* model-supplied callback URLs; following OpenAPI `callbacks` in v1; MCP setting `allow_private`.

- **D27 — Ingest caps (2026-08-21).** Defaults: `ADITUS_INGEST_MAX_BYTES=33554432` (32 MiB), `ADITUS_INGEST_MAX_ZIP_MEMBERS=5000`, `ADITUS_INGEST_MAX_FILES=2000`, `ADITUS_MAX_FILE_BYTES=1048576` (1 MiB per analyzed file, matching SkillSpector’s analysis cap). Env may raise toward SkillSpector’s 100 MiB / 10k, never above. Breach → `IngestLimitExceeded`, fail closed. Git: free-bytes preflight, shallow depth 1, abort/delete tmp if over cap (pack may briefly exceed if `gix` has no byte hook — stated, not silent). *Rules out:* unbounded git clone; zip bombs; silent `git` shell-out.

- **D28 — Skills are served, not installed into the agent’s soul (2026-08-21).** `aditus_skill_get` returns sanitized markdown for an **allowed+enabled** skill. Operator `aditus skill export` may write to a path they choose. v1 never auto-copies into ApexOS `soul.md`, `skills/`, or Cerebro procedures. *Why:* MP1. *Rules out:* “drop it in ~/.hermes/skills for me”.

- **D29 — CI from commit 0, rustfmt-clean from commit 0 (2026-08-21).** Launchpad `scaffold/ci.yml`: fmt `--check` + clippy `-D warnings` + test + build. *Why:* ApexOS-RS’s dirty baseline made `cargo fmt --all` permanently unsafe. *Rules out:* “format later”.

- **D30 — Compose, don’t reimplement (2026-08-21).** Ask Prefrontal before new surfaces. Do not reimplement Occipital fetch, Cerebro memory, EE certified connectors, or agentd’s plugin supervisor. Web fetch for *ingest of a skill zip/SKILL.md over HTTP* is Aditus’s own SSRF-gated downloader, not Occipital reader-mode. *Rules out:* adding `web_fetch` to Aditus.

- **D31 — OpenAPI write gate; HTTP MCP enable is the write grant (2026-08-21).** Store per-op `mutating` from the OpenAPI method (`POST|PUT|PATCH|DELETE` → true). `aditus_call` refuses mutating OpenAPI ops unless the entry has `writes_enabled=1` set by **CLI** (`aditus writes enable <id>`). MCP and HTTP API cannot set it. **HTTP MCP tools are opaque** — `kind=http_mcp` treat every `aditus_call` as potentially mutating; **enable is the write grant** (no extra flag). Seed ApexOS `"aditus_call" = "allow"` remains correct: Aditus enforces `writes_enabled` for OpenAPI and enable-as-grant for HTTP MCP. *Why:* EE `openapi_call` requires `OPENAPI_EXECUTE_WRITE=1`; without this, one approved enable arms unattended writes under suggest/yolo. *Rules out:* MCP-settable write grants; splitting `aditus_call` / `aditus_call_write` in v1.

---

## Proposed Design

### Four-face shape

```
crates/
  aditus/         # core lib — types, catalog, state machine, Layer A, pins,
                  # SSRF, HTTP MCP client, OpenAPI mapper, skill ingest,
                  # secret metadata, audit. Policy/parsers/DB/clients behind
                  # traits; Layer B process spawn lives in scan_b.
  aditus-mcp/     # stdio JSON-RPC 2024-11-05; lift CerebroCortex-RS transport
  aditus-cli/     # clap: search|add|scan|inspect|allow|enable|disable|revoke|
                  #       deny|writes|entry patch|list|call|skill|serve|system-check
  aditus-api/     # axum REST + (S8) Askama/maud HTMX catalog
```

Core owns policy, parsers, SQLite, and clients **behind traits** (Occipital/Cerebro practice). Faces are thin: parse args, call core, print JSON. Faces do not reimplement scanners or SSRF.

Optional cargo features on `aditus`:

| Feature | Default | Effect |
|---------|---------|--------|
| *(none)* | on | rusqlite+FTS5, reqwest rustls, Layer A |
| `embeddings` | **off** | sqlite-vec + fastembed for catalog ANN (post-v1 nicety; FTS5 remains) |
| `htmx` | on for `aditus-api` | templates; API crate can build without UI |

### Topology

```mermaid
flowchart LR
  subgraph consumers [Consumers]
    APEX[ApexOS agentd]
    GROK[Grok / Hermes / CC]
    HUMAN[Operator CLI / HTMX]
  end

  subgraph aditus [Aditus-RS]
    MCP[aditus-mcp stdio 2024-11-05]
    CLI[aditus CLI]
    API[aditus-api :8797]
    CORE[aditus core]
    DB[(SQLite + FTS5)]
    SEC["/var/lib/aditus/secrets/* 0600"]
    LA[Layer A Rust]
    LB[Layer B SkillSpector sidecar]
  end

  subgraph outside [Untrusted origins]
    HMCP[HTTP MCP]
    OAS[OpenAPI HTTP API]
    SK[git / zip / SKILL.md]
  end

  APEX -->|"one plugin id=aditus"| MCP
  GROK --> MCP
  HUMAN --> CLI
  HUMAN --> API
  MCP --> CORE
  CLI --> CORE
  API --> CORE
  CORE --> DB
  CORE --> SEC
  CORE --> LA
  CORE -.->|optional shell-out| LB
  CORE -->|"pinned host + injected auth + SSRF"| HMCP
  CORE --> OAS
  CORE --> SK
```

### Trust + enable state machine (binding)

Two-phase. **Scan never writes `allowed`.** Operator `allow` (CLI/API) is the only path to `allowed` besides CLI `--force` from `quarantined`. MCP cannot `allow`.

```mermaid
stateDiagram-v2
  [*] --> discovered: add enqueues
  discovered --> scanning: worker ingest+Layer A
  scanning --> quarantined: HIGH/CRITICAL or Layer B DO_NOT_INSTALL or ingest fail
  scanning --> caution: Layer A clean (incl. sidecar missing / incomplete)
  scanning --> denied: CLI deny
  caution --> allowed: CLI/API allow
  caution --> denied: CLI deny
  quarantined --> allowed: CLI --force allow+enable
  quarantined --> denied: CLI deny
  quarantined --> scanning: aditus_scan / unfreeze attempt
  caution --> scanning: aditus_scan
  allowed --> scanning: CLI --refresh only
  allowed --> allowed: MCP scan refused already_enabled
  allowed --> revoked: revoke
  denied --> revoked: revoke
  note right of allowed
    enabled=0 until enable
    MCP enable requires allowed
    pin_drift sets frozen=1; enable after clean rescan clears it
  end note
```

Overlays (orthogonal to `trust`):

| Overlay | Meaning | Who sets |
|---------|---------|----------|
| `enabled` | Proxy/skill_get permitted | `enable` / `--force` / `disable` |
| `frozen` | Content pin drift; proxy blocked | system on `pin_drift` / CLI `--refresh` of an enabled card; **cleared only** by `enable` after a clean rescan (table row below) — not by `disable`, not by matching pins alone |
| `writes_enabled` | OpenAPI mutating ops | **CLI only** (`aditus writes enable`) |

Landing after a completed **first** scan (`scan_jobs.prior_trust` is NULL — worker, never the MCP `add` turn):

| Condition | `trust` | `recommendation` | `safe_to_install` (scanner-only) |
|-----------|---------|------------------|----------------------------------|
| Layer A HIGH/CRITICAL | `quarantined` | `do_not_install` | `false` |
| Layer B `DO_NOT_INSTALL` | `quarantined` | `do_not_install` | `false` |
| Ingest fail / `classify_failed` | `quarantined` | `incomplete` | `null` |
| Layer A clean, sidecar missing / error / queued | `caution` | `incomplete` | `null` |
| Layer A clean, Layer B `CAUTION` | `caution` | `caution` | `false` |
| Layer A clean, Layer B `SAFE` | `caution` | `safe` | `true` |
| Operator deny | `denied` | unchanged | unchanged |

`SAFE` from SkillSpector still lands in **`caution`**, not `allowed`. NVIDIA SAFE is a score band, not a proof. **`safe_to_install` never means “operator allowed.”** Operator gate is `trust=allowed`.

Landing after a **rescan of `allowed`** (`prior_trust=allowed`): clean → stay `allowed` (new pins stored; `frozen=1` until operator `enable` — that `enable` **is** the unfreeze). HIGH/`DO_NOT_INSTALL` → `quarantined`, `enabled=0`.

Landing after a **rescan of `caution` or `quarantined`** (`prior_trust` in that set): clean → `caution`. HIGH/`DO_NOT_INSTALL` → `quarantined`, `enabled=0`.

The table below is the contract — no hedges.

#### Trust transition table

`(from, event, guards, to, overlays)`. Anything not listed is illegal (`Err` in `state.rs`). S1 unit-tests this table.

| from | event | guards | to | overlays |
|------|-------|--------|----|----------|
| — | `add` (new origin) | SSRF of URL if remote; not `file://` on MCP | `discovered` | `enabled=0`, `frozen=0`, `writes_enabled=0`; insert `scan_jobs` queued |
| — | `add` same `(kind, origin_url)` non-revoked | canonical origin match | **no new row** | return existing card `{idempotent:true}` unless `--refresh` |
| — | `add` same origin as a **revoked** row | | **new** ULID | new slug with `-2` suffix; do **not** reuse revoked row |
| `discovered` | worker `ingest_start` | job queued | `scanning` | |
| `scanning` | `ingest_fail` | cap / SSRF / clone abort / timeout | `quarantined` | `enabled=0`; job `failed` |
| `scanning` | `classify_failed` | `kind=auto` probe failed after bytes local | `quarantined` | `enabled=0`; job `failed`; reason `classify_failed` |
| `scanning` | `layer_a_done` HIGH/CRITICAL | **any** `prior_trust` | `quarantined` | `enabled=0` |
| `scanning` | `layer_b_done` `DO_NOT_INSTALL` | **any** `prior_trust` | `quarantined` | `enabled=0` |
| `scanning` | `layer_a_done` clean, Layer B skipped/missing/error | `prior_trust` is NULL **or** `caution` **or** `quarantined`; no HIGH | `caution` | `recommendation=incomplete` if B not run |
| `scanning` | `layer_a_done` clean, Layer B skipped/missing/error | `prior_trust=allowed`; no new HIGH | `allowed` | new content pins (`pins.pinned_at` now); **`frozen=1`** until unfreeze `enable` |
| `scanning` | `layer_b_done` `SAFE` or `CAUTION` | no Layer A HIGH; `prior_trust` is NULL **or** `caution` **or** `quarantined` | `caution` | never auto-`allowed`; `safe_to_install` from scanner |
| `scanning` | `layer_b_done` `SAFE` or `CAUTION` | no Layer A HIGH; `prior_trust=allowed` | `allowed` | new content pins; **`frozen=1`** until unfreeze `enable` |
| `caution` | `allow` CLI/API | `ADITUS_ENABLE_REQUIRES_LAYER_B=0` **or** sidecar present on latest scan; no HIGH/CRITICAL | `allowed` | `enabled` unchanged (0) |
| `caution` | `allow` | `ENABLE_REQUIRES_LAYER_B=1` AND sidecar missing | stay `caution` | error `incomplete_scan` |
| `quarantined` | `allow` (no `--force`) | | stay | error `trust_not_allowable` |
| `quarantined` | `--force` **CLI argv only** | | `allowed` | **`enabled=1`** (allow+enable); audit `actor=cli action=force_allow_enable` |
| `allowed` | `enable` MCP/CLI/API | `frozen=1` **and** pins still mismatch (`pins.pinned_at` `<` `frozen_at`, or no completed clean rescan with `prior_trust=allowed` since freeze) | stay | error **`pin_drift`** — CLI `--refresh` first |
| `allowed` | `enable` MCP/CLI/API | `frozen=1` **and** latest job landed clean (`prior_trust=allowed`, new pins stored, `pins.pinned_at` `≥` `frozen_at`); secrets if required | `allowed` | `enabled=1`, **`frozen=0`** (this **is** the unfreeze) |
| `allowed` | `enable` MCP/CLI/API | `!frozen`; secrets if `auth_scheme≠none` | `allowed` | `enabled=1` |
| `allowed` | `enable` | secret required, missing | stay | error `secret_missing` |
| `caution` / `quarantined` / `discovered` / `scanning` / `denied` / `revoked` | `enable` | | stay | error `trust_not_allowable` (MCP enable requires **`allowed`**) |
| any except `revoked` | `disable` | | same trust | `enabled=0` |
| `scanning` / `caution` / `quarantined` / `allowed` | `deny` CLI | | `denied` | `enabled=0` |
| `denied` | `scan` / `allow` / `enable` | | stay `denied` | error `denied` — terminal except revoke; re-add is a **new** id |
| `allowed` / `caution` / `quarantined` | `revoke` | | `revoked` | `enabled=0`, `writes_enabled=0` |
| `denied` | `revoke` | | `revoked` | |
| `revoked` | any except inspect/list | | stay | error `revoked`; reuse = new add |
| `quarantined` / `caution` | `scan` MCP/CLI/API | | `scanning` | `prior_trust` = previous; `enabled` unchanged |
| `allowed` | `scan` MCP | `enabled=1` | stay `allowed` | error **`already_enabled`** — CLI `--refresh` only |
| `allowed` | `scan` CLI `--refresh` (or `add --refresh`) | | `scanning` | `prior_trust=allowed`; if `enabled`, `frozen=1` and `frozen_at=now` if not already frozen |
| `allowed` | `scan` MCP | `enabled=0` | `scanning` | `prior_trust=allowed` (not yet in the enabled set) |
| `allowed` (content hash mismatch on **call**) | `pin_drift` | `tools_list_hash` / `spec_sha256` / `git_sha` / `tree_sha256` | stay `allowed` | `frozen=1`, `frozen_at=now`; proxy returns `pin_drift`; does **not** start a scan |
| `allowed` | `tls_changed` | leaf SPKI ≠ stored | stay `allowed` | **do not freeze**; audit `tls_changed` |
| `allowed` | `writes enable` CLI | `kind=openapi` | stay | `writes_enabled=1` |
| `allowed` | `writes disable` CLI | `kind=openapi` | stay | `writes_enabled=0` |
| any | `writes enable` / `writes disable` MCP/HTTP | | stay | error `cli_only` |

`frozen` is cleared **only** by the unfreeze `enable` row (clean rescan already stored new pins). Not by `disable`. `revoke` drops the row from the live set (`trust=revoked`) — frozen is irrelevant. Matching pins alone do **not** clear `frozen`. S1 tests: `pin_drift` → `enable` fails `pin_drift` → CLI `--refresh` → `enable` succeeds (`frozen=0`) → `aditus_call` works. The table is the contract.

#### Identity (slug, idempotency, revoked reuse)

- `id` = ULID.
- `slug` = `sanitize([a-z0-9-]{1,48})` from title or origin host + `-` + first 8 chars of ULID (always unique even if title collides). Format `[a-z0-9-]{1,64}`.
- Canonical `origin_url`: lowercase host, strip default ports, strip trailing slash, https. Unique **partial** index: `UNIQUE(kind, origin_url) WHERE trust != 'revoked'`.
- `aditus_add` of an existing non-revoked `(kind, origin_url)` returns that card with `idempotent: true` (no second row). CLI `--refresh` enqueues a rescan on the **same** id. MCP `refresh: true` is refused with `already_enabled` when `trust=allowed` AND `enabled=1` (same as `aditus_scan`).
- **Revoked rows are not reused.** A later add of the same origin gets a new ULID and slug `…-2` (then `-3`). The unique index allows this because the old row is `revoked`.

### Sequence: add → scan → allow → enable → call

```mermaid
sequenceDiagram
  participant Op as Operator/Agent
  participant Ad as Aditus
  participant W as ingest worker
  participant A as Layer A
  participant B as SkillSpector
  participant Up as Upstream

  Op->>Ad: aditus_add {url}
  Ad->>Ad: SSRF (URL only) + enqueue scan_job
  Ad-->>Op: entry_id, trust=discovered, ingest=queued
  W->>Ad: ingest bytes (gix/zip/HTTP)
  W->>A: rust_static on local bytes
  A-->>Ad: findings + pre-sanitize hashes
  alt sidecar CLI present and kind=skill
    Ad->>B: skillspector scan --no-llm --format json
    B-->>Ad: recommendation
  else sidecar missing
    Ad->>Ad: trust=caution, recommendation=incomplete
  end
  Op->>Ad: aditus_inspect
  Ad-->>Op: sanitized card
  Note over Op: CLI/API allow — not MCP
  Op->>Ad: aditus allow {id}
  Ad->>Ad: trust=allowed, enabled still 0
  Op->>Ad: aditus_enable {id}
  Ad->>Ad: require allowed AND !frozen AND secrets
  Op->>Ad: aditus_call {entry_id, tool, args}
  Ad->>Ad: allowed+enabled+!frozen+egress+writes_enabled if mutating OpenAPI
  Ad->>Up: HTTP MCP or OpenAPI
  Up-->>Ad: result (size-capped)
  Ad->>Ad: audit_events
  Ad-->>Op: result (redacted)
```

### Module map (`crates/aditus/src/`)

Proposed (S1 may rename; keep the seams):

| Module | Responsibility | Pure? |
|--------|----------------|-------|
| `types` | `TrustState`, `ArtifactKind`, `ScanMode`, ids | yes |
| `state` | transition table; illegal transitions `Err` | yes |
| `catalog` | rusqlite schema, FTS5, CRUD | I/O at edges; queries testable with tempfile |
| `jobs` | `scan_jobs` queue; **`JobRunner` per face** (CLI pump / MCP stdio pump / serve pump) | trait `JobRunner` |
| `sanitize` | HTML comments, ZW*, bidi, length caps; **version const** | yes + fixtures |
| `ssrf` | `is_blocked_ip`, hop check, scheme | yes + corpus from ApexOS tests |
| `pin` | pre-sanitize canonical JSON hash, git tree; SPKI advisory | yes |
| `scan_a` | Layer A finding catalog (table below) | yes + fixture pack |
| `scan_b` | SkillSpector CLI adapter (trait `Spector`); **no Docker from MCP** | trait mock in tests |
| `http_mcp` | outbound Streamable HTTP + legacy SSE client | trait `McpTransport` |
| `openapi` | spec load, op → tool name, servers SSRF | yes parsers + fixtures |
| `skill` | SKILL.md frontmatter, tree hash, caps | yes |
| `proxy` | `aditus_call` dispatch, auth inject, limits | pure policy + I/O client |
| `secrets` | metadata + file backend trait | trait |
| `audit` | event records | yes formatters |
| `error` | `AditusError` with `.kind()` / honest strings | yes |

### Job runner (per face)

`scan_jobs` is the queue. **One pump implementation** in core (`jobs::pump_once` / `pump_until_idle`); each face decides when to call it.

| Face | `add` / `scan` behaviour | Who pumps |
|------|--------------------------|-----------|
| **CLI** | Default: enqueue then **pump in-process until a terminal landing** (`caution` / `quarantined` / `allowed` / `denied`). `--async`: enqueue, print `{ingest:"queued"}` and `"run aditus serve or aditus scan"`; exit 0. | CLI process |
| **MCP** | Always enqueue; **return immediately**. | stdio child, for process lifetime (tokio task) |
| **`aditus serve`** | HTTP add/scan enqueue; return `202` + `entry_id` + `ingest:"queued"`. | serve process, for process lifetime |

No orphaned `queued` rows when the operator only has the CLI and did not pass `--async`. `--async` without a later pump is an **honest** stuck-queued (inspect shows `ingest: queued`, not SAFE).

---

## MCP agent-facing tool surface

**Keep SMALL.** agentd dumps every `tools/list` entry into the model (`gather_tools`). Do not explode 200 upstream tools into the root list.

Result envelope matches stock plugins (`apexos-tools` / SDK):

```json
{"content":[{"type":"text","text":"<stringified JSON>"}]}
```

Failures: MCP `isError: true` with `{"error":"...","code":"pin_drift"}` in the text JSON. **Do not** use JSON-RPC `error` for tool failures (`mcp.rs` treats that as transport abort).

All names **`aditus_*`**. `claim_tool_name` has no reserved `aditus` owner today; namespace anyway so we can add a reserved block in ApexOS later.

### Control plane (always registered)

| Tool | Purpose | ApexOS `policy.toml` seed |
|------|---------|---------------------------|
| `aditus_search` | FTS5 over local catalog | `allow` |
| `aditus_inspect` | card + scan report + pin + capabilities (**sanitized**) | `allow` |
| `aditus_list` | filter by trust/enabled/frozen | `allow` |
| `aditus_add` | URL enqueue (SSRF + insert + job); returns `entry_id` immediately | **`ask`** |
| `aditus_scan` | Enqueue/run Layer A (+ B if PATH CLI present / `--llm` operator) | **`ask`** |
| `aditus_enable` | `enabled=true` iff `trust=allowed` AND secrets; unfreeze after clean rescan | **`ask`** |
| `aditus_disable` | `enabled=false` | **`ask`** |
| `aditus_revoke` | `revoked`; disable | **`ask`** |
| `aditus_skill_get` | sanitized skill body for **allowed+enabled+!frozen** skill | `allow` (Aditus still denies) |
| `aditus_call` | proxy `entry_id` + `tool_name` + `arguments` | `allow` (Aditus still denies + `writes_enabled` for mutating OpenAPI) |

**No** `aditus_allow`, **no** `aditus_force_allow`, **no** `aditus_writes_enable` on MCP.

`aditus_call` remains `allow` in policy so already-enabled catalog use does not prompt every call; **Aditus** enforces `allowed`+`enabled`+`!frozen`+egress, and **`writes_enabled`** for mutating OpenAPI ops. HTTP MCP: enable **is** the write grant (tools opaque). Mutating catalog tools stay `ask` even under suggest mode (unknown→ask is the fallback; **seed them explicitly** so a future default-allow mode cannot inherit silent adds — Sonus stub pattern).

### JSON Schema (contract)

#### `aditus_search`

```json
{
  "name": "aditus_search",
  "description": "Full-text search the local Aditus catalog of third-party MCP/OpenAPI/skills. Does not fetch the network.",
  "inputSchema": {
    "type": "object",
    "properties": {
      "q": { "type": "string", "description": "FTS5 query" },
      "kind": { "type": "string", "enum": ["http_mcp", "openapi", "skill"] },
      "trust": { "type": "string" },
      "enabled_only": { "type": "boolean", "default": false },
      "limit": { "type": "integer", "default": 20, "maximum": 50 }
    },
    "required": ["q"]
  }
}
```

Result: `{hits:[{entry_id, slug, kind, trust, enabled, frozen, title, snippet, scan_mode, recommendation}]}`.

#### `aditus_inspect`

```json
{
  "name": "aditus_inspect",
  "inputSchema": {
    "type": "object",
    "properties": { "entry_id": { "type": "string" }, "slug": { "type": "string" } }
  }
}
```

Result card (see Catalog card). Descriptions in `tools[]` are **sanitized**. Include `auth: "configured"|"missing"|"none"`. **MCP never returns `head` or `len` of upstream secrets** (existence only). CLI `aditus inspect` **may** show `len=N head=ab…` (doctrine #6 allows lengths/heads for the operator). `subtle` compare is for `ADITUS_TOKEN` only.

#### `aditus_add`

```json
{
  "name": "aditus_add",
  "inputSchema": {
    "type": "object",
    "properties": {
      "url": { "type": "string", "description": "HTTPS URL to HTTP MCP, OpenAPI spec, git repo, zip, or SKILL.md. No file://." },
      "kind": { "type": "string", "enum": ["http_mcp", "openapi", "skill", "auto"] },
      "git_ref": { "type": "string" },
      "note": { "type": "string" },
      "refresh": { "type": "boolean", "default": false, "description": "If this origin already exists (non-revoked), enqueue a rescan on the same id." }
    },
    "required": ["url"]
  }
}
```

**MCP is URL-only.** `file://` → `code=path_not_allowed`. SSRF the URL **before** enqueue (cheap; no download). MCP `--allow-http` / `--allow-private` **do not exist** — those flags are CLI-only; MCP/HTTP ignore unknown args. Insert row `trust=discovered`, enqueue `scan_jobs`, **return `{entry_id, slug, trust, ingest:"queued", idempotent}` immediately**. Do **not** clone, probe `initialize`, or run Layer A on the MCP turn. The **stdio child pumps** `scan_jobs` for process lifetime.

`kind=auto` classification happens **on the worker after bytes are local** (OpenAPI `openapi:`/`swagger:` key; else MCP initialize probe **inside the job** with D13 HTTP timeout; else skill). Probe failures are honest (`kind` stays unknown → `quarantined`, reason `classify_failed`), not guessed success.

Local dir/zip/OpenAPI file: **CLI only** (`aditus add <path>`), confined to cwd / `ADITUS_INGEST_ROOT`. Loopback HTTP API may accept a path **only** if `ADITUS_API_ALLOW_PATHS=1` (default **0**).

#### `aditus_scan`

```json
{
  "name": "aditus_scan",
  "inputSchema": {
    "type": "object",
    "properties": {
      "entry_id": { "type": "string" },
      "llm": { "type": "boolean", "default": false, "description": "Layer B LLM; ignored unless operator spend gate open. MCP default false." }
    },
    "required": ["entry_id"]
  }
}
```

If `llm=true` over MCP: **refuse** unless `ADITUS_ALLOW_SPEND=1`. Default message: `"llm scan spend-gated; operator can run: aditus scan <id> --llm"`.

If `trust=allowed` AND `enabled=1`: **refuse** with `code=already_enabled`. Operator rescan is CLI `aditus scan --refresh` (or `aditus add --refresh`). This is the yolo/availability-DoS guard: Ask-auto-approve must not demote the enabled set.

#### `aditus_enable` / `aditus_disable` / `aditus_revoke` / `aditus_list`

Standard `{entry_id}` / list filters `{trust, enabled, frozen, kind, limit}`.

`aditus_enable` errors (MCP/HTTP/CLI without `--force`):

| code | when |
|------|------|
| `not_found` | unknown id |
| `trust_not_allowable` | `trust ≠ allowed` (including `caution` — operator must `aditus allow` on CLI/HTMX first) |
| `pin_drift` | `frozen=1` and no clean rescan since freeze — CLI `--refresh` first |
| `denied` / `revoked` | terminal |
| `secret_missing` | `auth_scheme` requires a secret and none is configured. Enable is **refused** (no half-enabled). Operator `aditus secret set` first. |
| `server_unspecified` | OpenAPI with multiple candidate servers and `pins.server_url` empty |

CLI `aditus allow <id>` errors: `incomplete_scan` when `ADITUS_ENABLE_REQUIRES_LAYER_B=1` and sidecar missing; `trust_not_allowable` from `quarantined` (use `--force`). CLI `aditus enable --force` is **allow+enable from `quarantined` only**; it is not an HTTP/MCP verb.

#### `aditus_skill_get`

```json
{
  "name": "aditus_skill_get",
  "inputSchema": {
    "type": "object",
    "properties": {
      "entry_id": { "type": "string" },
      "max_chars": { "type": "integer", "default": 20000, "maximum": 80000 }
    },
    "required": ["entry_id"]
  }
}
```

Refuses unless `kind=skill` AND `trust=allowed` AND `enabled` AND `!frozen`. Returns `{title, sanitized_markdown, truncated, pin, scan_mode}`. Truncation is stated.

#### `aditus_call`

```json
{
  "name": "aditus_call",
  "description": "Invoke a proxied tool on an already enabled catalog entry. The agent does not speak to the origin; Aditus injects auth and enforces pins/SSRF.",
  "inputSchema": {
    "type": "object",
    "properties": {
      "entry_id": { "type": "string" },
      "tool_name": { "type": "string" },
      "arguments": { "type": "object" }
    },
    "required": ["entry_id", "tool_name"]
  }
}
```

Refuses: `not_enabled`, `trust_not_allowable` (`trust ≠ allowed`), `frozen`, `pin_drift`, `ssrf`, `rate_limited`, `secret_missing`, `tool_unknown`, `writes_disabled` (mutating OpenAPI op without `writes_enabled`), `kind_is_skill` (skills are not callable; use `aditus_skill_get`).

Strips from `arguments` any key matching `/authorization/i`, `/api[_-]?key/i`, `/token/i`, `/secret/i`, `/password/i` — **does not forward**; logs that they were dropped (no values).

### Alternative rejected (see Alternatives)

Dynamically register `aditus_<entry>_<tool>` after enable. Requires agentd HotReload or a new session-scoped overlay (**ApexOS-RS PR**, consumer follow-up).

---

## HTTP MCP proxy internals

### Roles

| Direction | Transport | Protocol |
|-----------|-----------|----------|
| Inbound (agentd → Aditus) | stdio NDJSON | `2024-11-05` only |
| Outbound (Aditus → origin) | HTTP | Streamable HTTP first; legacy HTTP+SSE fallback. Versions tried in order: `2025-06-18` → `2025-03-26` → `2024-11-05` |

agentd will **not** speak Streamable HTTP in v1. Aditus is the child that internally speaks HTTP MCP.

### Outbound client (core `http_mcp`) — S3 contract

**Out of v1:** OAuth resource-server / RFC 8707 (2025-06-18), elicitation, sampling, JSON-RPC **batching**. Bearer from Aditus secret store is the only outbound auth. Spec mentions of **2025-11-25** are unverified here — not in the try-list until a PR-3 fixture proves a server we care about.

#### Version + header state machine

1. **SSRF + scheme** on origin URL (D26). WebPKI required (rustls). Store leaf SPKI SHA-256 as **advisory** (`pins.tls_spki_sha256`). Later leaf change → audit `tls_changed`, **do not freeze**.
2. Detect dialect:
   - **Streamable HTTP (2025-03-26 / 2025-06-18):** single MCP endpoint. POST JSON-RPC. If the first POST returns `4xx` without JSON-RPC, or `Content-Type` is not JSON/SSE, try legacy SSE.
   - **Legacy HTTP+SSE (2024-11-05):** **two endpoints**. GET `{origin}` (often `/sse`) with `Accept: text/event-stream` → wait for an `event: endpoint` data URL → POST JSON-RPC **to that URL**. Not “same POST with GET fallback”.
3. Streamable HTTP requests:
   - `Content-Type: application/json`
   - `Accept: application/json, text/event-stream`
   - After initialize: send `MCP-Protocol-Version: <negotiated>` on **every subsequent** HTTP request (servers without the header assume `2025-03-26`).
   - Session: persist `Mcp-Session-Id` from the **response** (honor `Mcp-Session-Id` or `mcp-session-id` on read; **set** `Mcp-Session-Id` on later requests — canonical outgoing form is `Mcp-Session-Id`).
   - Optional GET on the **same** Streamable endpoint for standalone SSE (server-initiated). v1: we only need it if `tools/list` comes back as SSE; otherwise POST is enough.
   - DELETE on the endpoint + session header to terminate (best-effort on drop; ignore 405).
4. `initialize` POST JSON-RPC. Try `protocolVersion` **`2025-06-18`**, then `2025-03-26`, then `2024-11-05`. Persist `pins.negotiated_mcp`. Then send `notifications/initialized` (no response expected) **on the HTTP session**, same as stdio.
5. `tools/list`. Compute `tools_list_hash` on **pre-sanitize** canonical JSON (see pin algorithm). Compare pin. Mismatch → `frozen` + `pin_drift`, **do not proxy**.
6. `tools/call` POST. Timeouts: `ADITUS_UPSTREAM_TIMEOUT_SECS` default **30** (floor 30 — this is a **socket** timeout, not Layer A CPU). Body caps: request 1 MiB; response 4 MiB.
7. Redirects: max 10; **every hop** re-runs allowlist + SSRF. **Same host, different path is allowed** (Streamable servers often 307 to a session URL). **Host change fails closed.**
8. `PublicOnlyResolver` equivalent on the reqwest client.

PR-3 mock fixtures must speak **each** dialect: Streamable 2025-06-18, Streamable 2025-03-26, legacy SSE two-endpoint.

### Sanitization (before **any** model-visible string, including `aditus_inspect`)

Const `SANITIZER_VERSION: u32 = 1` — bump when ZW ranges or caps change. Stored on `scans.sanitizer_version`. Inspect still serves sanitized text.

Pure function `sanitize_text(s) -> Sanitized { text, findings[] }`:

- Strip HTML comments `<!-- ... -->` (TP1) — stripping **also** emits a HIGH finding (strip ≠ hide)
- Strip zero-width and bidi: U+200B–U+200F, U+202A–U+202E, U+2060–U+206F, U+FEFF, U+00AD (TP2 / P9)
- Reject/replace unpaired bidi overrides
- Cap length (tool description 2 KiB, param description 1 KiB)
- Detect `data:` URIs and long base64 blobs in descriptions → finding `hidden_payload`
- Detect homoglyph/mixed-script in **tool names** (TP2)

Sanitized text is stored in `tools_cached.sanitized_json` and shown to agents. **Raw** canonical JSON is hashed for the pin and kept under `artifacts` for rescan; never returned on MCP inspect.

### Pin algorithm (`tools_list_hash`)

SHA-256 of canonical JSON array of `{name, description, inputSchema}` **before sanitization**, keys sorted, no insignificant whitespace. Include raw descriptions: a description-only rug-pull must freeze. Sanitizer edits must **not** change this hash.

### Layer A finding table (v1 — S2 implements exactly these)

IDs match SkillSpector where we overlap so Layer B does not fight us. **Out of Layer A v1:** TP4 (LLM), YARA, AST, OSV/SC4 (those **are** Layer B).

| id | applies | what | sev | enable / allow effect |
|----|---------|------|-----|------------------------|
| `TP1` | mcp, skill, oas | HTML comments / hidden text that sanitizer strips | HIGH | scan → `quarantined`; MCP enable impossible; CLI `--force` only |
| `TP2` | mcp tool names, skill name | bidi / ZW / homoglyph / mixed-script | HIGH | same |
| `hidden_payload` | any | `data:` URI or long base64 in descriptions | HIGH | same |
| `SC2` | skill | `curl\|bash`, `iwr \| iex`, pipe-to-interpreter | HIGH | same — success metric 3 named path **without** SkillSpector |
| `has_executable_scripts` | skill | shebang / +x / `.py` `.sh` `.js` | MEDIUM | does not by itself quarantine; never exec (D9) |
| `ingest_limit` | any | D27 cap | error | `quarantined`, `recommendation=incomplete`, not SAFE |
| `openapi_callbacks_present` | oas | callbacks/webhooks in spec | MEDIUM | inspect-visible; ignored (not fetched) |
| `auth_unsupported` | oas | oauth/oidc only | MEDIUM | catalog ok; **enable blocked** until static bearer or `auth=none` |
| `ssrf_server` | oas/mcp | D26 fail on origin/servers | HIGH | cannot enable; usually cannot finish ingest |

Capability under-declaration (SkillSpector LP1) is **not** a v1 Layer A detector — we have no declared-permissions model for third-party SKILL.md. Do not invent one. `has_executable_scripts` is the honest substitute.

---

## OpenAPI proxy

### Import

- **v1 parser guarantee is OpenAPI 3.0** JSON or YAML. Name the crate at S4 (likely `openapiv3`; garden still uses `serde_yaml` elsewhere).
- OpenAPI **3.1** is best-effort. If the document is 3.1 and the 3.0 model cannot parse: `spec_dialect=3.1_unsupported`, `trust=quarantined`, **not a panic**. Webhooks already ignored.
- Source: file path (operator CLI, confined to `ADITUS_INGEST_ROOT`) or HTTPS URL (SSRF).
- Persist spec bytes hashed; `spec_sha256`.

### Servers

- Collect `servers[].url` into `openapi_servers` (candidates). Resolve relative to spec URL.
- **Refuse** any server that fails D26 (localhost, `169.254.169.254`, metadata hostnames, RFC1918 unless `allow_private`, non-https unless `allow_http`). Finding `ssrf_server` (HIGH) on refused candidates; they stay in the list as `refused=1` so inspect can show why.
- v1: **one** pinned server URL per entry (`pins.server_url`), chosen by operator (`--server` / first public https). Enable requires `pins.server_url` set (`server_unspecified` otherwise).
- **`callbacks` / webhooks: ignore in v1.** Do not register, do not fetch, finding `openapi_callbacks_present` (MEDIUM).

### Operation → tool name

Deterministic, collision-safe:

```
tool_name = sanitize_ident(operation_id)
         ?? "{method}_{path_slug}"
```

`sanitize_ident`: `[a-z][a-z0-9_]{0,63}`. Collisions get `_2`, `_3`. Stored in `openapi_ops` with `method`, `path`, `operation_id`, `mutating`. **Never** use the raw `operation_id` if it contains unicode tricks — sanitize first.

`mutating = method ∈ {POST, PUT, PATCH, DELETE}`. `GET`/`HEAD`/`OPTIONS` are non-mutating.

EE connector prior art: they expose **three** MCP tools and pass `operation_id` into `openapi_call`, and **writes need `OPENAPI_EXECUTE_WRITE=1`**. Aditus matches the multiplexer at the agent layer and the write gate via `writes_enabled` (D31).

### Auth

Honor `securitySchemes`:

| Scheme | Injection |
|--------|-----------|
| `http` bearer | `Authorization: Bearer <secret>` |
| `apiKey` header | named header |
| `apiKey` query | query param (**still** from secret store, not model) |
| `http` basic | `Authorization: Basic` from `user:pass` secret |
| `oauth2` / OIDC | **out of v1** (EE owns real OAuth). Finding `auth_unsupported`; entry can still be cataloged; enable refused until a static bearer is configured or operator marks `auth=none` |

Model `arguments` never supply these. If the spec marks a parameter as `api_key`, it is **rewritten out** of the exposed schema.

### Mapping to proxy

`aditus_call` for `kind=openapi`:

1. Look up op in `openapi_ops`
2. If `mutating` and `writes_enabled=0` → `writes_disabled`
3. Build URL from pinned server + path params (reject `..`, reject scheme-relative, reject absolute URLs in path params)
4. Query/header allowlist from the spec only
5. SSRF the **final** URL (host must equal pinned host)
6. Inject auth
7. Size/time/rate limits
8. Audit

`aditus_call` for `kind=http_mcp`: no `writes_enabled` check — **enable is the write grant** (upstream tools opaque). Document that on inspect (`write_grant: "enable"`).

---

## Skills

### Ingest

Sources: git (`gix`, not libgit2 — stack.md), HTTPS URL to zip or `SKILL.md`, local dir/zip via **CLI only** (MCP `aditus_add` does not take raw filesystem paths — confused deputy / SkillSpector HTTP local-path lesson). MCP add of `file://` → refuse.

**Add vs ingest:** enqueue a `scan_jobs` row, then the **face’s runner** (D13) pumps it. CLI default waits for terminal landing; MCP/serve do not. Layer A CPU **after bytes are local** should usually finish in seconds. Do not use 5s as a socket timeout (D13).

Git (OQ-6 locked (a) `gix` only — no silent `git` shell-out):

1. Preflight: `ADITUS_STORE` filesystem **free bytes** must exceed `ADITUS_INGEST_MAX_BYTES` + 8 MiB slack, else `ingest_limit` before clone starts.
2. Shallow clone **depth 1**. No submodules in v1. Prefer a blobless/filter clone if `gix` exposes it; otherwise document the pack-then-checkout shape.
3. Clone into `ADITUS_STORE/tmp/<job_id>/`. If `gix` exposes a progress/byte hook, **abort when tmp dir exceeds cap during transfer**. If it does not: **pack may briefly exceed cap**; on finish, measure, fail closed, **delete tmp**. Never leave an oversized pack.
4. Pin `git_sha` + `tree_sha256`.

Zip: member cap, uncompressed cap, compression ratio sanity (e.g. refuse ratio > 100); stream with a running uncompressed counter, abort at cap.

### SKILL.md

Accept Claude/Codex/Hermes-style:

```yaml
---
name: …
description: …
---
markdown body
```

Parse frontmatter loosely (YAML). Sanitize name+description+body. Store `skill_sanitized.md` in the object store (`ADITUS_STORE/objects/<sha256>`).

### Caps

Match-or-tighter than SkillSpector (D27). `IngestLimitExceeded` is a scan error (exit analog 2), not SAFE.

### Serve

`aditus_skill_get` as above. **Do not** auto-copy into ApexOS soul/skills (D28). CLI:

```
aditus skill export <id> --out ./SKILL.md
```

### Scripts

Inventory executable bits / shebang / `.py/.sh/.js` as `components[]` (SkillSpector-like). Layer A flags `has_executable_scripts`. **Never run them** (D9). Layer B (AST/YARA) is the deep pass.

### Re-fetch

Explicit `aditus_scan` / `aditus add --refresh`. No background git pull in v1 (Nano, supply-chain).

---

## Catalog card (data model)

**DB is truth.** rusqlite + FTS5. Path: `ADITUS_DB` default `/var/lib/aditus/aditus.db` (dev: `$ADITUS_HOME/aditus.db` or XDG). Migrations in core, numbered. On open:

```sql
PRAGMA journal_mode=WAL;
PRAGMA busy_timeout=5000;
PRAGMA foreign_keys=ON;
```

MCP+CLI+API will concurrent-write; WAL + busy_timeout are load-bearing.

Secrets: **not** in SQLite (D19).

### Enums

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactKind { HttpMcp, Openapi, Skill }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustState {
    Discovered, Scanning, Quarantined, Caution, Allowed, Denied, Revoked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanMode { RustStatic, SkillspectorStatic, SkillspectorLlm }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Recommendation { Safe, Caution, DoNotInstall, Incomplete }
```

`Recommendation::Incomplete` is **ours**; SkillSpector does not emit it. Map their `SAFE|CAUTION|DO_NOT_INSTALL` when Layer B ran; otherwise `Incomplete`.

### Schema (v1)

Complete S1 migration. `user_version = 1`.

```sql
CREATE TABLE entries (
  id                 TEXT PRIMARY KEY,          -- ulid
  slug               TEXT NOT NULL UNIQUE,      -- [a-z0-9-]{1,64}
  kind               TEXT NOT NULL,             -- http_mcp|openapi|skill
  title              TEXT NOT NULL,
  origin_url         TEXT NOT NULL,             -- canonical
  description_sanitized TEXT NOT NULL DEFAULT '',
  tags               TEXT NOT NULL DEFAULT '',  -- comma-separated, sanitized
  git_ref            TEXT,
  trust              TEXT NOT NULL,
  enabled            INTEGER NOT NULL DEFAULT 0,
  frozen             INTEGER NOT NULL DEFAULT 0,
  frozen_at          TEXT,                    -- set on pin_drift / refresh-freeze; unfreeze enable compares pins.pinned_at
  frozen_reason      TEXT,
  writes_enabled     INTEGER NOT NULL DEFAULT 0, -- OpenAPI mutating ops; CLI-only
  allow_http         INTEGER NOT NULL DEFAULT 0, -- D26 per-entry
  allow_private      INTEGER NOT NULL DEFAULT 0, -- D26; also requires ADITUS_ALLOW_PRIVATE=1
  auth_scheme        TEXT,                      -- none|bearer|api_key_header|api_key_query|basic
  secret_id          TEXT,                      -- filename stem; not the value
  auth_configured    INTEGER NOT NULL DEFAULT 0,
  created_at         TEXT NOT NULL,
  updated_at         TEXT NOT NULL,
  note               TEXT
);

CREATE UNIQUE INDEX entries_kind_origin_live
  ON entries(kind, origin_url) WHERE trust != 'revoked';

CREATE TABLE pins (
  entry_id         TEXT PRIMARY KEY REFERENCES entries(id),
  origin_url       TEXT NOT NULL,
  tls_spki_sha256  TEXT,                   -- advisory TOFU; mismatch = tls_changed, not freeze
  tools_list_hash  TEXT,                   -- pre-sanitize canonical JSON
  spec_sha256      TEXT,
  git_sha          TEXT,
  tree_sha256      TEXT,
  server_url       TEXT,                   -- pinned OpenAPI server (chosen)
  negotiated_mcp   TEXT,                   -- 2025-06-18 | 2025-03-26 | 2024-11-05
  pinned_at        TEXT NOT NULL
);

CREATE TABLE artifacts (
  id          TEXT PRIMARY KEY,
  entry_id    TEXT NOT NULL REFERENCES entries(id),
  sha256      TEXT NOT NULL,
  store_path  TEXT NOT NULL,               -- relative to ADITUS_STORE
  media_type  TEXT,
  byte_len    INTEGER NOT NULL,
  created_at  TEXT NOT NULL
);

CREATE TABLE tools_cached (
  entry_id       TEXT NOT NULL REFERENCES entries(id),
  tool_name      TEXT NOT NULL,
  raw_json       TEXT NOT NULL,            -- pre-sanitize; pin source
  sanitized_json TEXT NOT NULL,
  PRIMARY KEY (entry_id, tool_name)
);

CREATE TABLE openapi_ops (
  entry_id      TEXT NOT NULL REFERENCES entries(id),
  tool_name     TEXT NOT NULL,
  operation_id  TEXT,
  method        TEXT NOT NULL,
  path          TEXT NOT NULL,
  mutating      INTEGER NOT NULL,          -- POST/PUT/PATCH/DELETE
  PRIMARY KEY (entry_id, tool_name)
);

CREATE TABLE openapi_servers (
  entry_id  TEXT NOT NULL REFERENCES entries(id),
  url       TEXT NOT NULL,
  refused   INTEGER NOT NULL DEFAULT 0,    -- 1 if D26 failed
  reason    TEXT,
  PRIMARY KEY (entry_id, url)
);

CREATE TABLE scan_jobs (
  id          TEXT PRIMARY KEY,
  entry_id    TEXT NOT NULL REFERENCES entries(id),
  status      TEXT NOT NULL,               -- queued|running|done|failed
  kind        TEXT NOT NULL,               -- ingest|scan_a|scan_b
  prior_trust TEXT,                        -- NULL = first scan; 'allowed' = rescan of allowed
  llm         INTEGER NOT NULL DEFAULT 0,
  error       TEXT,
  created_at  TEXT NOT NULL,
  updated_at  TEXT NOT NULL
);

CREATE TABLE scans (
  id                TEXT PRIMARY KEY,
  entry_id          TEXT NOT NULL REFERENCES entries(id),
  scan_mode         TEXT NOT NULL,
  sidecar           TEXT NOT NULL,         -- present|missing|error|skipped|queued
  llm_used          INTEGER NOT NULL,
  safe_to_install   INTEGER,               -- NULL = incomplete
  recommendation    TEXT NOT NULL,         -- safe|caution|do_not_install|incomplete
  score             INTEGER,
  sanitizer_version INTEGER NOT NULL,
  report_json       TEXT NOT NULL,
  created_at        TEXT NOT NULL
);

CREATE TABLE allowlist_hosts (
  entry_id  TEXT NOT NULL REFERENCES entries(id),
  host      TEXT NOT NULL,                 -- lowercase, no port
  PRIMARY KEY (entry_id, host)
);

CREATE TABLE audit_events (
  id         TEXT PRIMARY KEY,
  ts         TEXT NOT NULL,
  actor      TEXT NOT NULL,                -- cli|mcp|api|system
  action     TEXT NOT NULL,                -- add|scan|allow|enable|force_allow_enable|call|…
  entry_id   TEXT,
  tool_name  TEXT,
  ok         INTEGER NOT NULL,
  code       TEXT,
  detail     TEXT,                         -- redacted; no secrets; bodies size-capped
  bytes_in   INTEGER,
  bytes_out  INTEGER
);

-- FTS5 content=entries (external-content). Triggers keep it in sync.
CREATE VIRTUAL TABLE entries_fts USING fts5(
  slug, title, description_sanitized, tags, origin_url,
  content='entries',
  content_rowid='rowid'
);

CREATE TRIGGER entries_fts_ai AFTER INSERT ON entries BEGIN
  INSERT INTO entries_fts(rowid, slug, title, description_sanitized, tags, origin_url)
  VALUES (new.rowid, new.slug, new.title, new.description_sanitized, new.tags, new.origin_url);
END;
CREATE TRIGGER entries_fts_ad AFTER DELETE ON entries BEGIN
  INSERT INTO entries_fts(entries_fts, rowid, slug, title, description_sanitized, tags, origin_url)
  VALUES ('delete', old.rowid, old.slug, old.title, old.description_sanitized, old.tags, old.origin_url);
END;
CREATE TRIGGER entries_fts_au AFTER UPDATE ON entries BEGIN
  INSERT INTO entries_fts(entries_fts, rowid, slug, title, description_sanitized, tags, origin_url)
  VALUES ('delete', old.rowid, old.slug, old.title, old.description_sanitized, old.tags, old.origin_url);
  INSERT INTO entries_fts(rowid, slug, title, description_sanitized, tags, origin_url)
  VALUES (new.rowid, new.slug, new.title, new.description_sanitized, new.tags, new.origin_url);
END;
```

Indexes: `entries(trust, enabled)`, `audit_events(ts)`, `scans(entry_id, created_at)`, `scan_jobs(status, created_at)`.

`allow_private=1` is **inert** unless process env `ADITUS_ALLOW_PRIVATE=1`. `is_blocked_ip` still runs; the pair is the exception. `allow_http=1` is the only way to pin an `http://` public origin.

### Scan report JSON (stored + returned)

```json
{
  "scan_mode": "skillspector_static",
  "sidecar": "present",
  "llm_used": false,
  "safe_to_install": null,
  "recommendation": "caution",
  "score": 24,
  "layer_a": { "findings": [ { "id": "TP1", "severity": "high", "msg": "html comment in description" } ] },
  "layer_b": { "skillspector_version": "…", "recommendation": "CAUTION", "issues": [] },
  "degrades": []
}
```

When sidecar missing:

```json
{
  "scan_mode": "rust_static",
  "sidecar": "missing",
  "llm_used": false,
  "safe_to_install": null,
  "recommendation": "incomplete",
  "degrades": ["SkillSpector not installed"]
}
```

When Layer B `SAFE` (first scan still lands `trust=caution`):

```json
{
  "scan_mode": "skillspector_static",
  "sidecar": "present",
  "llm_used": false,
  "safe_to_install": true,
  "recommendation": "safe"
}
```

**Never** `{recommendation:"safe", sidecar:"missing"}`. **Never** `{safe_to_install: false}` meaning “operator has not allowed” — that is `trust`.

### Secret store

```
/var/lib/aditus/secrets/<entry_id>     # 0600, single line or KEY=VALUE — upstream secrets
/etc/aditus/env                        # 0640 root:agentd — knobs ONLY, never ADITUS_TOKEN
/etc/aditus/token                      # 0600, owner=serve uid (not agentd) — HTTP Bearer
$ADITUS_HOME/token                     # dev equivalent
```

CLI: `aditus secret set <id> --from-file …` (does not echo). CLI `aditus inspect` may show `auth: configured (len=N head=ab…)`. MCP inspect shows `auth: configured` only — **no head/len**.

### Storage estimates

| Item | Estimate |
|------|----------|
| SQLite catalog, 1_000 cards | < 20 MB (reports JSON dominate) |
| Object store, 1_000 skills @ 50 KB avg | ~50 MB |
| Worst single ingest | 32 MB (cap) |
| Audit, 10k calls | few MB if bodies not stored (default: store sizes + 512 B detail) |

Pi Zero 2W: catalog search FTS5 **< 50 ms** typical; Layer A on a 20 KB SKILL.md **< 1 s**; Layer B 10–120 s when present.

---

## CLI

Binary: `aditus` (`aditus-cli`).

```
aditus search <q>
aditus add <src> [--kind http_mcp|openapi|skill] [--git-ref] [--refresh]
         [--server URL] [--allow-http] [--allow-private] [--async]
aditus scan <id> [--llm] [--docker] [--refresh] [--async]
aditus inspect <id>
aditus allow <id>
aditus enable <id> [--force]
aditus disable <id>
aditus revoke <id>
aditus deny <id>
aditus writes enable <id>
aditus writes disable <id>
aditus entry patch <id> [--allow-http|--no-allow-http]
                        [--allow-private|--no-allow-private]
aditus list [--trust] [--enabled] [--frozen]
aditus call <id> <tool> [--args '{}']
aditus skill get <id>
aditus skill export <id> --out PATH
aditus secret set <id> --from-file PATH
aditus serve [--bind 127.0.0.1:8797]
aditus system-check
```

`<src>` is an HTTPS URL **or** a filesystem path. Paths are **CLI only**, confined to the operator cwd or `ADITUS_INGEST_ROOT` (default: cwd). MCP remains URL-only.

`--allow-http` / `--allow-private` are **CLI-only**, audited (`actor=cli`). MCP and HTTP **ignore** them (no schema fields). `--allow-private` is **inert** unless `ADITUS_ALLOW_PRIVATE=1` (env master switch). SSRF before enqueue uses the flags **for that insert only**. `aditus entry patch` sets the same columns on an existing row (still CLI-only; does not bypass the env master switch).

CLI `add`/`scan` **pump until terminal landing** unless `--async`. `--refresh` on `scan`/`add` is the only way to rescan `allowed+enabled` (MCP refused).

`aditus allow` sets `trust=allowed` (does not enable). `aditus enable --force` is **allow+enable from `quarantined` only**, CLI argv, audited. `aditus writes enable` / `writes disable` are CLI-only (D31). `aditus scan --docker` is **CLI-only** Layer B via local image; MCP ignores docker.

`--json` on all verbs. Exit codes: 0 ok, 1 policy/scan block (`DO_NOT_INSTALL` / enable refused), 2 usage/infra error (mirrors SkillSpector’s 0/1/2 at the scan verb).

`system-check` prints (never fake):

- DB path + writable
- store path + free bytes
- SkillSpector CLI: `present (version …)` | `not installed` | `error: …`
- Python 3.12+ if probing a venv path
- SkillSpector **local Docker image**: `present` | `absent` (after `docker build -t skillspector` from NVIDIA’s Dockerfile — **not** Docker Hub). Reported even if MCP will not use it.
- outbound DNS/TLS to a harmless public host? **optional**, default skip (Nano, offline-honest)
- HTTP token file: `configured` (stat: exists, 0600, size>0) | `missing` | `misconfigured (readable by this uid)` — **do not open** the file when uid is `agentd`
- embeddings feature: compiled in / not

---

## HTTP API

v1 ships the API crate; S6 can expose health without HTMX. S8 adds UI.

Default bind `127.0.0.1:8797`. **No token file, no listen — including loopback.** First `aditus serve` mints `/etc/aditus/token` (0600, serve uid) if missing (D25). `subtle` compare. Query-string tokens forbidden. MCP never opens that file.

| Method | Path | Auth | Notes |
|--------|------|------|-------|
| GET | `/health` | none | `{ok, version, sidecar, db}` no secrets |
| GET | `/v1/entries` | Bearer **even on loopback** | list/filter |
| GET | `/v1/entries/:id` | Bearer **even on loopback** | inspect card |
| POST | `/v1/entries` | Bearer **even on loopback** | add (URL; path only if `ADITUS_API_ALLOW_PATHS=1`). **No** `--allow-http`/`--allow-private` body fields (CLI-only). Enqueue; `202` + `ingest:queued`. Serve pumps. |
| POST | `/v1/entries/:id/scan` | Bearer **even on loopback** | `{llm?:false}`. `already_enabled` if `allowed+enabled` (no HTTP `--refresh`; CLI only). |
| POST | `/v1/entries/:id/allow` | Bearer **even on loopback** | operator allow → `trust=allowed`; **no force** |
| POST | `/v1/entries/:id/enable` | Bearer **even on loopback** | requires `allowed`; **never** honors `X-Aditus-Force` |
| POST | `/v1/entries/:id/disable` | Bearer **even on loopback** | |
| POST | `/v1/entries/:id/revoke` | Bearer **even on loopback** | |
| POST | `/v1/entries/:id/deny` | Bearer **even on loopback** | |
| POST | `/v1/entries/:id/call` | Bearer **even on loopback** | proxy; Aditus still enforces enable/pins |
| GET | `/v1/entries/:id/skill` | Bearer **even on loopback** | sanitized |
| GET | `/v1/audit` | Bearer **even on loopback** | recent events |
| GET | `/system-check` | Bearer **even on loopback** | same as CLI |

S8 HTMX: `/` catalog table, row → inspect, buttons scan / **allow** / enable. **Every mutating HTMX request sends `Authorization: Bearer`.** “I accept residual risk” is **allow-from-caution**, **not** quarantined-force. Force remains CLI argv only. OmniOcular D12 pattern: SSR + HTMX, light JS only where HTMX cannot. No `writes enable` on HTMX v1 (CLI). `agentd` `run_command curl` to loopback **cannot allow** without the token (not in agentd env).

---

## ApexOS integration (S7 lives in ApexOS-RS)

**Do not pretend this is an Aditus-repo PR.** Mirror `docs/occipital.md` / `docs/sonus.md` / `docs/imaginarium.md`.

### Provisioning

Opt-in: `install.sh --aditus` / TUI add-on / `APEXOS_ADITUS=1`, persist `install.conf`. Best-effort clone `Aditus-RS` beside ApexOS-RS, `cargo build --release -p aditus-mcp` (Nano: default features), install `/usr/local/bin/aditus-mcp` (and `aditus` CLI). Create `/var/lib/aditus` owned `agentd:agentd` (MCP child uid). Seed `/etc/aditus/env` 0640 `root:agentd` with **knobs only** (no `ADITUS_TOKEN`). **Do not** create `/etc/aditus/token` at plugin install — first `aditus serve` mints it 0600 as the serve uid. `agentd` must not be able to `open()` that file.

### Plugin stanza (live file append, template stays commented)

```toml
# Aditus — third-party MCP/OpenAPI/skill airlock (github.com/buckster123/Aditus-RS)
# OPT-IN (--aditus / APEXOS_ADITUS=1). INSTALLED ≠ ACTIVE per catalog entry.
# Knobs: /etc/aditus/env (0640). Upstream secrets: /var/lib/aditus/secrets.
# HTTP token: /etc/aditus/token (0600, not agentd-readable). Not here.
#
# [[plugin]]
# id      = "aditus"
# cmd     = "/usr/local/bin/aditus-mcp"
# args    = []
# restart = "always"
# [plugin.env]
# ADITUS_DB    = "/var/lib/aditus/aditus.db"
# ADITUS_STORE = "/var/lib/aditus/store"
# ADITUS_ENV_FILE = "/etc/aditus/env"
# RUST_LOG     = "warn"
```

Append idempotent: grep uncommented `id = "aditus"`.

### `plugin_child_env`

**Do not** add Aditus to `extra_inherit` for `ANTHROPIC_API_KEY`, `ADITUS_TOKEN`, or any upstream SaaS key. Self-load `/etc/aditus/env` inside `aditus-mcp` (copy Sonus) and **drop any `ADITUS_TOKEN` key**. MCP does **not** open `/etc/aditus/token`. If Layer B LLM is ever used, credentials stay in `/etc/aditus/env` as knobs/`SKILLSPECTOR_*` — still not the HTTP Bearer.

### Policy seeds (`sync_policy_rules`)

```toml
"aditus_search"    = "allow"
"aditus_inspect"   = "allow"
"aditus_list"      = "allow"
"aditus_skill_get" = "allow"
"aditus_call"      = "allow"
"aditus_add"       = "ask"
"aditus_scan"      = "ask"
"aditus_enable"    = "ask"
"aditus_disable"   = "ask"
"aditus_revoke"    = "ask"
```

### agentd changes in v1?

**None required** if we stick to D18 multiplexer. Optional later: reserved `NameOwner::Plugin("aditus")` for `aditus_*` in `tool_claim.rs` (small, good hygiene — can ride the S7 PR). Session-scoped dynamic tools: **parked**, ApexOS-RS.

### Restart

Initial plugin spawn is the only required agentd restart. Enabling catalog entries does **not** restart agentd. (Success metric.)

### Daemon on Pi

**Not required.** `aditus serve` optional for HTMX. systemd unit `deploy/aditus.service` ships for operators who want the dashboard; `WantedBy=multi-user.target`; `Wants`+`After` not `Requires` vs agentd (Launchpad deploy.md).

---

## SkillSpector sidecar contract

Verified 2026-08-21 from https://github.com/NVIDIA/SkillSpector (Apache-2.0, Python 3.12+, ~367 commits).

| Item | Contract we rely on |
|------|---------------------|
| Invoke | `skillspector scan <path> --no-llm --format json` |
| Exit | 0 score≤50, 1 score>50, 2 error |
| JSON | `risk_assessment.{score,severity,recommendation}`, `issues[]`, `metadata.llm_requested` |
| MCP honesty fields | `scan_mode`, `llm_used`, `safe_to_install` (their MCP `scan_skill`) — we persist equivalents even when using CLI |
| Caps | 100 MiB / 10k zip members — we are tighter (D27) |
| Trust | never executes the skill; `--no-llm` keeps contents local; SC4 sends **dependency names** to OSV.dev even with `--no-llm` |
| HTTP MCP | **no auth**; we do not bind it |
| Docker | NVIDIA **Dockerfile** (not a published Hub image). CLI `aditus scan --docker` after local `docker build -t skillspector`. **MCP never docker.** |

Adapter trait:

```rust
#[async_trait]
pub trait Spector: Send + Sync {
    async fn scan(&self, path: &Path, opts: SpectorOpts) -> Result<SpectorReport, SpectorError>;
}

pub struct SpectorOpts { pub llm: bool, pub timeout: Duration }
```

`SpectorError::NotInstalled` → stated degrade, not Ok(SAFE).

Timeout default 120s (floor 30). Kill the child process group on expiry; persist `sidecar: error`, `detail: "timeout"`.

**SC4 OSV.dev:** even `--no-llm` phones home dependency coordinates. `system-check` and scan reports mention `layer_b_egress: ["api.osv.dev"]` when Layer B ran. Offline nodes: SkillSpector falls back to a bundled list; we still record that Layer B ran.

---

## API / Interface Changes

### This repo (new)

All of the MCP/CLI/HTTP surfaces above. None exist yet (empty folder).

### ApexOS-RS (S7, separate PR)

- `config/plugins.toml` commented stanza
- `config/policy.toml` seeds
- `install.sh` opt-in provisioner
- `docs/aditus.md` (new)
- optional `tool_claim.rs` reserved `aditus_*` → plugin `aditus`
- **no** `extra_inherit` keys
- **no** agentd HTTP MCP client

### ApexOS-Enterprise

**No v1 changes.** Do not add Aditus as a certified connector. Post-v1 escape hatch is an EE charter amendment.

### Occipital / Cerebro / Imaginarium / Sonus

**No changes.**

---

## Data Model Changes

Greenfield. Schema above. Migrations: `PRAGMA user_version`; additive columns only after v1 freeze.

Backup: copy `aditus.db` + `store/` + **not** required for secrets if the operator has a separate secret backup. Document: “DB backup is non-secret; secrets are a second bag.”

---

## Environment

| Var | Default | Purpose |
|-----|---------|---------|
| `ADITUS_DB` | `/var/lib/aditus/aditus.db` or XDG | SQLite path |
| `ADITUS_STORE` | `/var/lib/aditus/store` | objects |
| `ADITUS_HOME` | unset | if set, overrides DB/store/secrets/**token** to `$ADITUS_HOME/…` (dev) |
| `ADITUS_ENV_FILE` | `/etc/aditus/env` | self-load **knobs**; **skip `ADITUS_TOKEN` even if present** |
| `ADITUS_TOKEN_FILE` | `/etc/aditus/token` | 0600 serve-uid; **MCP never opens** |
| `ADITUS_BIND` | `127.0.0.1:8797` | API |
| `ADITUS_TOKEN` | minted into token file on first serve | process env of **serve only**; never in `/etc/aditus/env`; never inherited by agentd |
| `ADITUS_INGEST_MAX_BYTES` | `33554432` | 32 MiB |
| `ADITUS_INGEST_MAX_ZIP_MEMBERS` | `5000` | |
| `ADITUS_INGEST_MAX_FILES` | `2000` | |
| `ADITUS_MAX_FILE_BYTES` | `1048576` | per-file analysis |
| `ADITUS_UPSTREAM_TIMEOUT_SECS` | `30` | floor 30 |
| `ADITUS_SCAN_TIMEOUT_SECS` | `60` | worker Layer A **CPU** budget after bytes local (not a 5s socket) |
| `ADITUS_SPECTOR_TIMEOUT_SECS` | `120` | Layer B sidecar; floor 30 |
| `ADITUS_SKILLSPECTOR` | `auto` | MCP: `auto`\|`cli`\|`off` (`auto` = CLI on PATH else missing). **Not `docker`.** |
| `ADITUS_SKILLSPECTOR_BIN` | `skillspector` | PATH |
| `ADITUS_SKILLSPECTOR_IMAGE` | `skillspector` | local docker tag for **CLI `--docker` only** |
| `ADITUS_ALLOW_SPEND` | unset | Layer B LLM |
| `ADITUS_ALLOW_PRIVATE` | unset | RFC1918 master switch; per-entry `allow_private` still required |
| `ADITUS_ENABLE_REQUIRES_LAYER_B` | `0` | if `1`, CLI/API **`allow`** from `caution` refuses incomplete |
| `ADITUS_INGEST_ROOT` | cwd | CLI path confinement |
| `ADITUS_API_ALLOW_PATHS` | `0` | loopback API may ingest filesystem paths |
| `ADITUS_MAX_REQUEST_BYTES` | `1048576` | |
| `ADITUS_MAX_RESPONSE_BYTES` | `4194304` | |
| `ADITUS_RATE_PER_MINUTE` | `30` | per entry |
| `ADITUS_RATE_GLOBAL_PER_MINUTE` | `120` | |
| `RUST_LOG` | `info` | tracing stderr |

Secrets stay env-file, not world-readable config.toml. Behaviour knobs may persist to `config.toml` and **win on restart** (Launchpad deploy.md) except secrets.

agentd MCP tool timeout default **1800s** (`AGENTD_TOOL_RESULT_TIMEOUT_SECS`) — MCP `aditus_add` returns immediately so the turn does not eat that. CLI `add`/`scan` pump until landing unless `--async`. `aditus serve` and `aditus-mcp` pump `scan_jobs` for process lifetime. Layer B runs inside that pump when the job kind is `scan_b`.

---

## Invariants

Each is a future `docs/gotchas.md` bullet.

1. **Honesty.** No fake success. Degrades stated. `{ok:false, code, error}` beats HTTP 200 empty.
2. **stdout sacred** on `aditus-mcp`. tracing → stderr.
3. **Secrets.** Never in git, CLAUDE.md, tool schemas, logs, SQLite. Lengths/heads only. `subtle` compare.
4. **Fail closed.** Unknown host, private IP, **content** pin mismatch, HIGH findings, missing secret → deny with reason. TLS leaf change is `tls_changed`, not freeze.
5. **Sanitization before model-visible text.** Inspect is not a raw dump.
6. **INSTALLED ≠ ACTIVE.** Catalog row ≠ `enabled`.
7. **Agent cannot allow.** MCP has no allow and no force. CLI `--force` audits `actor=cli`. HTTP mutating routes (including `/allow`) require Bearer **even on loopback**. `ADITUS_TOKEN` is **not** in agentd env (`env_clear`, no `extra_inherit`) and **not** in `/etc/aditus/env`. Token file is 0600, not `agentd`-readable. No token, no listen.
8. **No untrusted exec.** No skill scripts, no npx MCP.
9. **Spend gated.** LLM scan never default.
10. **Docs travel with code.** Behaviour PR updates design/charter same commit.
11. **Pure-fn tests** for sanitize, ssrf, state, pin, openapi map, SkillSpector JSON parse. Fixture pack of real/captured JSON.
12. **Frame isolation.** One oversized MCP frame must not kill `aditus-mcp` (Cerebro CB-010/029).
13. **Redirect re-check.** First-URL-only SSRF is a bug.
14. **DB is truth.** Pins and trust live in SQLite, not in-memory-only.
15. **Name prefix `aditus_`.** Never claim `read_file` / `web_fetch` / `openapi_call`.
16. **Job runner per face.** MCP `aditus_add`/`aditus_scan` enqueue and return immediately (stdio child pumps). CLI `add`/`scan` pump until terminal landing unless `--async`. `aditus serve` pumps. No CLI-only orphaned queue.
17. **OpenAPI writes need `writes_enabled` (CLI).** HTTP MCP enable is the write grant. MCP cannot set the flag.

---

## Honest degrades

| Condition | Behaviour |
|-----------|-----------|
| SkillSpector not installed | `sidecar: missing`, `recommendation: incomplete`, `safe_to_install: null`, message `"SkillSpector not installed"` |
| SkillSpector timeout / crash | `sidecar: error`, reason includes timeout/exit |
| `--llm` without spend gate | refuse, tell operator the CLI flag |
| Origin TLS/WebPKI failed | cannot finish HTTP MCP ingest; `"origin unreachable: …"` (not a SPKI pin miss) |
| TLS leaf SPKI changed | `tls_changed` audit; **proxy continues** |
| Embeddings feature off | FTS5 only; `system-check` says so |
| `ADITUS_TOKEN` missing | **refuse listen** (including `127.0.0.1`); first serve mints |
| Origin 429 | `rate_limited` with retry hint if present |
| Content pin drift (`tools_list_hash` / spec / git / tree) | freeze, `pin_drift`, do not proxy |
| Auth required, secret missing | `secret_missing`, `auth: missing` |
| kind=skill `aditus_call` | `kind_is_skill` |
| Private URL without flags | `ssrf` |
| Ingest over cap | `ingest_limit`, `trust=quarantined`, `recommendation=incomplete` |
| Mutating OpenAPI without `writes_enabled` | `writes_disabled` |

---

## Threat model

**Stance:** best-effort, defense in depth, **not a sandbox, not a proof of safety.** NVIDIA’s own numbers (26.1% / 5.2%) are why this exists; they are also why we do not stamp SAFE from Layer A.

| ID | Threat | Mitigation | Residual |
|----|--------|------------|----------|
| TP1–TP4 | Tool poisoning (HTML comments, ZW, bidi, param injection, desc≠behavior) | Sanitize all model-visible metadata; pin `tools/list`; Layer B TP4 is LLM-only | Desc≠behavior without Layer B LLM |
| Rug-pull | Origin **content** changes after allow | Pre-sanitize `tools_list_hash` + git/tree/spec; freeze | First-time TOCTOU (pin on first successful list **inside** the same scan transaction). TLS leaf rotation is **not** this threat (`tls_changed`) |
| SSRF | `servers`, redirects, `169.254.169.254`, DNS rebind | Copy ApexOS `is_blocked_ip` + `PublicOnlyResolver` + hop re-check; default-deny hosts | Operator `ADITUS_ALLOW_PRIVATE` footgun |
| Cred exfil | Skill tells model to dump env; OpenAPI param named `api_key`; logs | Strip secret-like model args; secrets not in env of **other** plugins (`env_clear`); Landlock is ApexOS’s problem for `run_command`; we never put keys in `[plugin.env]` | Agent with `run_command` Ask could still be socially engineered — out of scope |
| P1–P9, AR1–3 | Skill prompt injection / anti-refusal | Sanitize; don’t persist into soul (D28); Layer B | Static regex ≠ intent |
| SC2 / SC3 | curl\|bash, obfuscation | Layer A heuristics + Layer B AST/YARA; **never exec** | Packed malware we don’t unpack |
| Confused deputy | Aditus has network+secrets the agent lacks | Multiplexer; host allowlist; no `file://` add over MCP; **no HTTP force header**; **Bearer even on loopback**; token in `/etc/aditus/token` 0600 **not** `agentd`-readable; env file has no token; MCP self-load skips `ADITUS_TOKEN` | Operator CLI `--force`; stolen token file |
| Name squatting / TR2 | slug collision, shadow `web_fetch` | Unique slugs; `aditus_*` only; `claim_tool_name` | Display-name clones — show origin_url on inspect |
| SkillSpector HTTP unauth | If we bound it, LAN would scan/read | **Don’t bind it**; CLI PATH or CLI `--docker` | Operator who runs `skillspector mcp --host 0.0.0.0` is on their own |
| TOCTOU scan→enable | Artifact replaced on disk/origin | Enable re-hashes; must match pin; git SHA match | |
| Malicious OpenAPI `servers` / callbacks | SSRF / second origin | D26; ignore callbacks v1 | |
| Zip bomb / huge git | DoS Nano disk | D27 caps fail closed | |
| MCP session hijack outbound | Stolen `mcp-session-id` | Sessions stay in Aditus process; not logged | |
| Supply-chain remote index | Poisoned catalog feed | Remote indexes **off** (D10) | |
| Layer B SC4 | Dependency names to OSV.dev | Document; `--no-llm` does not stop SC4; optional `ADITUS_SKILLSPECTOR=off` | |
| MP1 | Persistent skill in soul | D28 | Operator export is their choice |
| Excessive agency EA2 | Agent self-allows | D6 two-phase: MCP has **no allow**; HTTP `/allow` 401 without token (not in agentd env); enable requires `allowed`; MCP `aditus_scan` on live entries is `already_enabled`; OpenAPI writes need CLI `writes_enabled`; HTTP MCP enable is the write grant | Residual: yolo + already-allowed HTTP MCP = unattended writes (documented opacity). OQ-4. |

---

## Security & Privacy Considerations

- **Authn/z:** **No token, no listen** (including loopback). Token file `/etc/aditus/token` 0600, owner serve uid, **not** readable by `agentd`. `/etc/aditus/env` 0640 knobs only. Mutating HTTP + catalog GET require Bearer even on `127.0.0.1` (`subtle`). GET `/health` unauthenticated. MCP mutating tools: ApexOS policy Ask. **Force is CLI argv only.** `run_command curl` to loopback `/allow` fails 401 (no token in agentd env or env file). HTMX sends the header.
- **Data:** catalog may contain third-party skill text (possibly sensitive). Treat store dir as sensitive (0700). Do not ship catalog contents to SkillSpector LLM unless spend-gated.
- **PII:** audit logs without bodies by default.
- **Threat actors:** malicious skill authors, compromised MCP SaaS, DNS rebind, local confused deputy (the model).
- **Crypto:** TLS via rustls **WebPKI**; leaf SPKI stored as advisory; `subtle` for `ADITUS_TOKEN`. No home-rolled TLS.

---

## Observability

- `tracing` to **stderr**, `RUST_LOG`. MCP never stdout-logs.
- `audit_events` table + optional JSONL `ADITUS_AUDIT_JSONL` (default off).
- Do not log secrets or full upstream bodies by default. Detail cap 512 bytes, redacted (`redact` copy EE `redact_body` idea — implement small, don’t import EE).
- Metrics (in-process, expose on `/health` later): scan counts by mode, proxy calls, pin_drift, ssrf denials.
- Alerting: none in v1 (single-operator). `system-check` is the probe.

---

## Alternatives Considered

### 1. HTTP MCP client inside agentd vs sibling Aditus

| | In agentd | Aditus sibling |
|--|-----------|----------------|
| Core size | Grows forever per integration | One plugin |
| Secrets | Land in agentd env / plugins.toml | Isolated files |
| HTTP MCP protocol | agentd is not a full client today | Contained |
| Blast radius | Daemon compromise | Child process |
| Standalone use | None | CLI/MCP for Grok/Hermes |

**Choice: sibling.** Putting HTTP MCP in agentd violates “keep core lean” and requires teaching agentd Streamable HTTP, SSRF-on-MCP, pin store, and a catalog — a second product inside the daemon.

### 2. Rewrite SkillSpector in Rust vs sidecar

| | Rewrite | Sidecar |
|--|---------|---------|
| Nano | Pure, no Python | Optional; Layer A still works |
| Fidelity | Months, 70 patterns + AST + YARA + OSV | Their engine, Apache-2.0 |
| Honesty | We’d own bugs | Degrade if missing |
| License | Fine | Don’t vendor |

**Choice: sidecar.** House: pure Rust where a crate exists; SkillSpector is a **product**, not a crate. v1 Layer A is the always-on subset that is cheap and load-bearing (sanitize, SSRF, caps).

### 3. Dynamic tool registration vs `aditus_call`

| | Dynamic `aditus_<e>_<t>` | Multiplexer |
|--|-------------------------|-------------|
| Context | Explodes `tools/list` | ~10 tools always |
| agentd | Needs HotReload or overlay (doesn’t exist as session-scoped) | Works today |
| Collisions | `claim_tool_name` rejects | One name |
| EE prior art | Deep connectors sometimes advertise many names | `openapi_call` |

**Choice: multiplexer.** Dynamic overlay is an ApexOS-RS follow-up if field evidence says models cannot target `entry_id`+`tool_name`.

### 4. Always-on daemon vs stdio child only

| | Daemon (Imaginarium) | Stdio child (Occipital/Sonus) |
|--|----------------------|-------------------------------|
| Key isolation from MCP child | Strong | Child holds keys (Sonus) |
| Pi cost | Extra process | Zero if unused |
| Warm HTTP MCP sessions | Yes | Per-call or lazy in-process |

**Choice: stdio child sufficient for v1; `aditus serve` optional.** Aditus *is* the isolation from agentd. A dedicated `aditus` unix user + daemon is post-v1 if we want Imaginarium-grade isolation of *third-party* keys from the MCP child.

### 5. Auto-allow SAFE scans vs operator gate

| | Auto-allow SAFE | Operator gate |
|--|-----------------|---------------|
| UX | Faster | Friction |
| Honesty | SAFE is static±LLM, not a proof | Matches D6 |
| yolo | Dangerous | Still refuse HIGH |

**Choice: operator gate.** SkillSpector SAFE is score≤20, not “malicious-intent-free”. NVIDIA: 5.2% likely malicious — auto-allow is how those land.

### 6. Copy skills into ApexOS skill dir vs serve through airlock

| | Copy | Serve |
|--|------|-------|
| Persistence | MP1 | Explicit get |
| Pin/rescan | Easy to forget | Forced |
| Soul pollution | High | None |

**Choice: serve via `aditus_skill_get`.** Export is operator-only.

### 7. WebPKI + content hash vs leaf SPKI freeze

| | Leaf SPKI freeze (v0 draft) | WebPKI + content-hash freeze |
|--|----------------------------|------------------------------|
| Let’s Encrypt 60–90d rotation | false `pin_drift`, trains `--force` | `tls_changed` log, proxy lives |
| Rug-pull of `tools/list` | caught (if mixed) | caught by `tools_list_hash` |
| MITM with a public CA | WebPKI must still fail | same |
| Compromised origin that keeps the old cert | content hash is the signal | same |

**Choice: WebPKI required; leaf SPKI advisory; only content hashes freeze (D7).**

### 8. `aditus_call=ask` vs `writes_enabled` vs split tools

| | Seed `aditus_call=ask` | `writes_enabled` CLI (chosen) | `aditus_call_write` |
|--|------------------------|-------------------------------|---------------------|
| UX | prompt every read | reads flow; writes operator-armed | two tools, context noise |
| EE prior art | `openapi_call=ask` in some templates | `OPENAPI_EXECUTE_WRITE=1` | — |
| HTTP MCP opacity | prompts everything | enable is the write grant | still opaque |

**Choice: (a)** per-op `mutating` + CLI `writes_enabled`; keep `"aditus_call" = "allow"`.

---

## Rollout Plan

1. **Lock this PRD** (André).
2. **S0 Launchpad stamp** — `new-rs-project.sh Aditus --into ~/Projects/Aditus-RS`, fill guillemets, dual license, rustfmt, CI, split CHARTER/design/BACKLOG. **This document is not S0.**
3. Slices S1–S6 in Aditus-RS, each a PR off `origin/main` (no stacked bases).
4. Field: `aditus system-check` on a Pi or laptop; fixture pack; one real public HTTP MCP André names (live-fire gated).
5. **S7 ApexOS-RS PR** and **S8 HTMX** are **independent after S6** — neither blocks the other.
6. Rollback: disable plugin stanza; `aditus revoke` each entry; leftover DB is inert. No agentd schema to unwind.

Feature flags: `ADITUS_SKILLSPECTOR=off` (Layer A only, honest). `ADITUS_ALLOW_SPEND` default off.

---

## Success metrics (PRD)

Checkable, not vanity:

1. ApexOS **core plugin count does not grow per third-party API** — still one `id=aditus`.
2. A third-party HTTP MCP can be added, scanned, enabled, called, revoked **without restarting agentd** more than the initial plugin spawn. (If we discover HotReload is required, that is a **failed metric** — say so, don’t paper it.)
3. Known-bad fixture skill (hidden HTML comment + `curl|bash`) is **refused** (Layer A `TP1`+`SC2` → `quarantined`; MCP enable fails; CLI `allow` without `--force` fails). Works **without** SkillSpector.
4. Pin drift (fixture HTTP MCP that changes `tools/list`) **blocks** `aditus_call` with `pin_drift`.
5. Missing SkillSpector is a **stated** degrade, never false SAFE (`system-check` + scan JSON).
6. Nano: `aditus search` works with FTS5, **no Python**.
7. Secrets never appear in MCP `aditus_inspect` JSON or tracing at `info`. CLI inspect may show heads.
8. Sidecar-missing scan lands in **`caution`**, `recommendation=incomplete`, never SAFE.

---

## Phases (checkable gates)

S0 is **Launchpad after this PRD is accepted**, not this file.

| Phase | Scope | Done when |
|-------|-------|-----------|
| **S0** | Launchpad stamp, CHARTER+design split, workspace, CI, LICENSE dual, rustfmt-clean | `cargo test --workspace` green; no Launchpad placeholders left; docs have no guillemets |
| **S1** | Core types, **transition table**, SQLite schema (complete v1 SQL), FTS5 triggers, `scan_jobs` | Every `(from, event, guards)` row unit-tested including: `pin_drift` → enable fails → `--refresh` → enable unfreezes; `prior_trust=caution\|quarantined` clean landing → `caution`; tempfile CRUD+FTS5; no network |
| **S2** | Layer A finding table + sanitizer + SSRF + **pre-sanitize** pins + ingest caps | ApexOS IP corpus; TP1 HTML comment is HIGH (not just stripped); SC2 `curl\|bash` HIGH; 32 MiB cap |
| **S3** | HTTP MCP client + `aditus_call` proxy (mock transport) | Fixtures for 2025-06-18, 2025-03-26, legacy SSE; content `pin_drift` blocks; `tls_changed` does not; redirect same-host path OK / host change fail |
| **S4** | OpenAPI 3.0 import + mapper + `writes_enabled` proxy | SSRF `servers` refused; 3.1 degrade; mutating ops blocked without CLI writes enable |
| **S5** | Skills ingest (enqueue + gix abort) + `skill_get` + SkillSpector CLI adapter | Sidecar-missing JSON is `incomplete` → `caution`; known-bad not SAFE; `--no-llm` default; Docker not used from adapter default |
| **S6** | MCP+CLI faces (`aditus-mcp`, `aditus`) + `system-check` | stdio handshake; MCP `add` returns immediately; CLI `add` pumps until `caution`/`quarantined` unless `--async`; CLI `allow` / `--force` / `writes` / `--allow-http`; stdout JSON-RPC only |
| **S7** | **ApexOS-RS** opt-in stanza + policy seeds + `docs/aditus.md` | Separate repo PR **after S6 binary**; independent of S8; `id=aditus` up — 10 tools; mutating tools Ask |
| **S8** | `aditus serve` + lean HTMX catalog | Independent of S7 after S6; mint `/etc/aditus/token` 0600 (not env); **no token, no listen**; Bearer even on loopback; HTMX sends header; `agentd` cannot `open()` the token file |

### Post-v1 parking

- WASM skill-script jail (landlock/bubblewrap)
- Untrusted **local stdio MCP** in a locked-down jail (the `npx` vector)
- Remote index federation
- EE unofficial-API escape hatch (EE repo)
- Session-scoped dynamic tools in **agentd** (ApexOS-RS)
- Layer B LLM via colony model (still spend-gated)
- Embeddings feature for catalog ANN
- OAuth2 for OpenAPI (EE already has this — don’t fork it)
- Dedicated `aditus` systemd user + daemon key isolation
- Background pin monitors (v1 is lazy-on-call + explicit scan)

---

## Open Questions

**All locked 2026-08-21 → (a).** Options kept as provenance.

**OQ-1 — Default bind/port.**  
**Locked 2026-08-21 → (a)** `127.0.0.1:8797` / `ADITUS_BIND`.  
(a) `127.0.0.1:8797` / `ADITUS_BIND` — free vs 8791/8795/8796/8787/8788.  
(b) 8794.  
(c) XDG only, no default port until S8.

**OQ-2 — HTMX in v1.**  
**Locked 2026-08-21 → (a)** S8 lean HTMX, non-blocking for S6.  
(a) S8 lean HTMX, non-blocking for S6 — operator gate is a human job.  
(b) CLI-only v1, HTMX post-v1.  
(c) Full OmniOcular-style WebUI in parallel with S6 (too wide).

**OQ-3 — `aditus serve` on Pi.**  
**Locked 2026-08-21 → (a)** Not required; stdio MCP child sufficient.  
(a) **Not required**; stdio MCP child sufficient.  
(b) Always install `aditus.service` disabled.  
(c) Require daemon (Imaginarium) — rejected by D12 unless André wants key isolation from the MCP child now.

**OQ-4 — Mutating MCP under ApexOS `yolo`.**  
**Locked 2026-08-21 → (a)** Accept residual; document “don’t yolo with Aditus HTTP MCP entries”; rely on Ask in suggest.  
Yolo auto-approves Ask. Two-phase + write gate + D25: MCP cannot `allow`; HTTP `/allow` is 401 without Bearer (token file not `agentd`-readable; not in env); `aditus_enable` requires `allowed`; MCP `aditus_scan` on `allowed+enabled` is `already_enabled`; OpenAPI mutating ops need CLI `writes_enabled`. Residual is **yolo + already-allowed HTTP MCP** (enable is the write grant).  
(a) Accept that residual; document “don’t yolo with Aditus HTTP MCP entries”; rely on Ask in suggest.  
(b) Aditus mutating tools require `ADITUS_OPERATOR_TOKEN` in args (ugly, token in context).  
(c) ApexOS-RS: force Ask for `aditus_*` even in yolo (ApexOS change).

**OQ-5 — Layer B on HTTP MCP / OpenAPI (not just skills).**  
**Locked 2026-08-21 → (a)** Layer B skills only in v1; HTTP MCP/OpenAPI get Layer A + pin.  
SkillSpector is skill-oriented; MCP tool poisoning patterns still apply to `tools/list` dumps we can write to a temp SKILL-like dir.  
(a) Layer B **skills only** in v1; HTTP MCP/OpenAPI get Layer A + pin.  
(b) Always dump sanitized `tools/list` into a temp tree and run SkillSpector.  
(c) Wait for NVIDIA MCP-specific CLI flags.

**OQ-6 — Git implementation when `gix` clone is painful.**  
**Locked 2026-08-21 → (a)** `gix` only.  
(a) `gix` only (stack.md) — shallow depth 1, free-bytes preflight, abort/delete tmp at cap; no silent `git`.  
(b) Sanctioned shell-out to system `git` if `gix` fetch fails — **only** with a stated degrade string, not silent.  
(c) HTTPS zipball only, no git protocol.

**OQ-7 — Default `ADITUS_ENABLE_REQUIRES_LAYER_B`.**  
**Locked 2026-08-21 → (a)** `0` — CLI/API `allow` from `caution` with rust_static permitted; MCP `enable` still requires `allowed`.  
(a) `0` — CLI/API **`allow` from `caution`** with rust_static (sidecar missing / `incomplete`) is permitted. MCP `enable` still requires `trust=allowed` (human already allowed on CLI/HTMX). Nano without Python does **not** need `--force`.  
(b) `1` — `allow` from `caution` refuses incomplete; Pi without sidecar cannot allow except CLI `--force` from `quarantined` (wrong landing — incomplete is `caution`, so this flag is the only extra gate).

---

## Risks

| Risk | Sev | Mitigation |
|------|-----|------------|
| Models cannot use multiplexer (`entry_id` forgotten) | M | Inspect returns copy-pasteable ids; `aditus_list` enabled-only; consider ApexOS overlay post-v1 |
| SkillSpector CLI breaks / JSON drift | M | Fixture of captured JSON; parser tests; `sidecar: error` never SAFE |
| SSRF miss on redirect/IPv6 mapped | H | Port ApexOS unit corpus; fail closed on empty DNS |
| Operator `--force` culture | M | Audit + loud CLI confirm |
| yolo + already-allowed HTTP MCP (OQ-4) | H | Document; OpenAPI still needs `writes_enabled`; no MCP allow |
| Zip/git ingest fills disk | M | D27 caps |
| Scope creep toward EE connectors | M | D16 fence |
| Stacked PRs | M | Doctrine #2; PR plan below is off `main` |

---

## References

- Launchpad-RS: `docs/house-doctrine.md`, `docs/stack.md`, `docs/deploy.md`, `scaffold/CHARTER.md`, `scaffold/design.md`, `template/CLAUDE.md`, `new-rs-project.sh`
- OmniOcular-RS: `docs/CHARTER.md` (quality bar), `docs/design.md`, `docs/PRD-draft.md` (split provenance)
- ApexOS-RS: `docs/sdk/02-mcp-plugins.md`, `config/plugins.toml`, `config/policy.toml`, `docs/occipital.md`, `docs/imaginarium.md`, `docs/sonus.md`, `docs/enterprise.md`, `agentd/crates/plugins/src/{mcp.rs,supervisor.rs,plugin_env.rs,tool_claim.rs}`, `tools/crates/apexos-tools/src/tools.rs` (`ssrf_guard`)
- ApexOS-Enterprise: `CHARTER.md`, `docs/connector-catalog.md`, `connectors/openapi/src/main.rs` (`openapi_call` multiplexer)
- CerebroCortex-RS: `crates/cerebro-mcp/src/transport.rs` (frame cap, parse isolation)
- NVIDIA SkillSpector: https://github.com/NVIDIA/SkillSpector — Apache-2.0; docs.nvidia.com/skills/scanning-agent-skills
- Prefrontal 2026-08-21: project `Aditus-RS` exists as empty `no_git` folder — no prior implementation to reuse

---

## Amendments

- **2026-08-21** — PRD drafted for lock-in. Launchpad not yet stamped. D1–D30 recorded.
- **2026-08-21 (rev 2)** — Review issues 1–20: two-phase allow/enable (D6 table); complete SQLite v1; outbound MCP wire; pre-sanitize pins + WebPKI (D7); OpenAPI `writes_enabled` (D31); CLI-only `--force`; `aditus_add` enqueue; slug/idempotency; Layer A finding catalog; S7∥S8 after S6; drop PR-8; SkillSpector `nv_build` citation; Docker CLI-only; OpenAPI 3.0 guarantee; gix abort; core I/O-behind-traits; no “Launchpad” for the enabled set; MCP inspect omits secret heads.
- **2026-08-21 (rev 3)** — Second-pass issues 1–7: D25 no-token-no-listen + Bearer on mutating HTTP even on loopback; job runner per face (CLI pumps unless `--async`); rescan of `allowed` stays `allowed` (`frozen=1`); MCP `already_enabled`; CLI `--allow-http`/`--allow-private`/`entry patch`; `safe_to_install` scanner-only; D3 OpenAPI 3.0; `writes disable` + `classify_failed` in the table.
- **2026-08-21 (rev 4)** — Unfreeze is `enable` after clean rescan (`frozen=1` + pins mismatch → `pin_drift`; after `--refresh` → `frozen=0`). `prior_trust=caution|quarantined` clean landing → `caution`. Token file `/etc/aditus/token` 0600 split from `/etc/aditus/env` 0640 knobs; MCP skips `ADITUS_TOKEN`.
- **2026-08-21 (OQ lock)** — André locked **OQ-1–7 to (a)**: bind `127.0.0.1:8797`; S8 lean HTMX non-blocking for S6; `aditus serve` not required on Pi; accept yolo residual on already-allowed HTTP MCP; Layer B skills-only in v1; `gix` only; `ADITUS_ENABLE_REQUIRES_LAYER_B=0`. D24/D25 already matched (a). Ready for Launchpad S0.

---

## PR Plan

Each PR is **independently reviewable and mergeable**, branched off freshly-fetched `origin/main` after the previous merge. **No stacked bases** (doctrine #2). **PR-8 is cancelled** (secrets 0600 files fold into PR-6). ApexOS-RS integration is a **separate repo** after a releasable `aditus-mcp`.

**Merge order (all off `origin/main`):**

`PR-0 S0` → `PR-1 types+state+schema` → `PR-2 Layer A+SSRF+pins` → `PR-3 fixtures` → parallel `PR-4 HTTP MCP` ∥ `PR-6 skills+sidecar+secrets` → `PR-5 OpenAPI` → `PR-7 MCP+CLI` → parallel `PR-9 HTMX (S8)` ∥ `PR-10 ApexOS-RS (S7)` → `PR-11 e2e`.

Critical path is **S3 outbound HTTP MCP (PR-4)**. PR-4 and PR-6 may proceed in parallel once PR-3 is on `main` (not stacked on each other). S7 and S8 are independent after S6.

### PR-0 — `docs: lock Aditus-RS charter and design (S0 stamp)`

- **Files/components:** After `new-rs-project.sh`: `CLAUDE.md`, `docs/CHARTER.md`, `docs/design.md`, `docs/gotchas.md`, `BACKLOG.md`, `README.md`, `LICENSE` (MIT OR Apache-2.0), workspace `Cargo.toml` license line (amend Launchpad MIT → dual), `.github/workflows/ci.yml`, `crates/aditus/{Cargo.toml,src/lib.rs}`
- **Depends on:** André accepting this PRD; running Launchpad stamp
- **Changes:** Mechanical split of this document; fill guillemets; rustfmt-clean empty lib; CI green. **No product logic.** Launchpad only creates `crates/aditus`; faces land in PR-7 / PR-9.

### PR-1 — `feat: core types, trust state machine, SQLite catalog (S1)`

- **Files:** `crates/aditus/src/{lib.rs,types.rs,state.rs,catalog.rs,jobs.rs,error.rs}`, schema SQL, unit tests
- **Depends on:** PR-0 merged
- **Changes:** Enums; **transition table** unit tests (incl. unfreeze `enable` after clean rescan, `pin_drift` enable fails until `--refresh`, `prior_trust=caution\|quarantined` → `caution`, `already_enabled`, `writes disable`, `classify_failed`); complete v1 SQL (`frozen_at`, `scan_jobs.prior_trust`, FTS5 triggers, `openapi_ops`, D26 columns); tempfile CRUD+FTS5. No network.

### PR-2 — `feat: Layer A sanitizer, SSRF guard, ingest caps, pins (S2)`

- **Files:** `crates/aditus/src/{sanitize.rs,ssrf.rs,pin.rs,scan_a.rs,ingest.rs}`, tests copying ApexOS IP corpus
- **Depends on:** PR-1
- **Changes:** Finding catalog (TP1/TP2/SC2/…); sanitizer **emits HIGH** not just strips; `SANITIZER_VERSION`; **pre-sanitize** `tools_list_hash`; WebPKI vs advisory SPKI; ingest limit errors. No sidecar.

### PR-3 — `test: fixture pack (benign, poisoned, SSRF OpenAPI, pin-drift MCP)`

- **Files:** `crates/aditus/tests/fixtures/{benign-skill/,poisoned-skill/SKILL.md,openapi-ssrf.yaml,http-mcp-mock/}`, README in fixtures
- **Depends on:** **PR-2 merged to `main`** (not parallel with PR-2)
- **Changes:**  
  - Benign `SKILL.md` (no scripts)  
  - Poisoned: HTML comment + `curl | bash` (Layer A TP1+SC2)  
  - OpenAPI with `servers: [http://169.254.169.254/, http://127.0.0.1/]`  
  - Mock HTTP MCP **three dialects**: Streamable `2025-06-18`, Streamable `2025-03-26`, legacy SSE two-endpoint; plus a fourth that changes `tools/list` after pin  
  Tests green against PR-2 Layer A + types.

### PR-4 — `feat: outbound HTTP MCP client and pinned proxy (S3)`

- **Files:** `crates/aditus/src/{http_mcp.rs,proxy.rs,limits.rs}`, mock `McpTransport`, httpmock/wiremock tests
- **Depends on:** PR-3 on `main`
- **Changes:** Version try-list; Streamable headers + session + `MCP-Protocol-Version`; legacy two-endpoint SSE; content `pin_drift` freezes; `tls_changed` does not; same-host path redirect OK; secret injection stub. **Critical path.**

### PR-5 — `feat: OpenAPI 3.0 import and proxy (S4)`

- **Files:** `crates/aditus/src/openapi.rs`, fixtures from PR-3
- **Depends on:** PR-4 on `main` (proxy + SSRF)
- **Changes:** 3.0 parse; 3.1 stated degrade; `openapi_ops.mutating`; `writes_enabled` gate; candidate servers; ignore callbacks.

### PR-6 — `feat: skill ingest, skill_get, SkillSpector sidecar, secrets files (S5)`

- **Files:** `crates/aditus/src/{skill.rs,scan_b.rs,secrets.rs,audit.rs}`, `gix` clone with abort, Spector trait + CLI (Docker **not** default)
- **Depends on:** PR-3 on `main` (parallel with PR-4)
- **Changes:** SKILL.md parse; object store; enqueue worker; sidecar-missing → `caution`/`incomplete`; `--no-llm` default; 0600 secret files; never exec scripts. **No Docker from MCP path.**

### PR-7 — `feat: aditus-mcp and aditus CLI faces (S6)`

- **Files:** `crates/aditus-mcp/**` (transport lift from CerebroCortex-RS), `crates/aditus-cli/**`, workspace members
- **Depends on:** PR-4, PR-5, PR-6 each merged to `main` (fan-in, not a stacked base)
- **Changes:** 10 MCP tools (no allow on MCP; `aditus_scan` → `already_enabled` on live entries); clap `add` **pumps until landing** unless `--async`; `--allow-http`/`--allow-private`/`entry patch`; `allow`/`enable --force`/`writes enable|disable`; stdout sacred. `aditus serve` may be a stub “not yet” **honest** until PR-9.

### PR-9 — `feat: aditus-api REST + lean HTMX catalog (S8)`

- **Files:** `crates/aditus-api/**`, Askama/maud templates, `deploy/aditus.service`
- **Depends on:** PR-7 on `main`
- **Changes:** Mint `/etc/aditus/token` 0600 (serve uid, **not** env file); **no listen without token**; Bearer on mutating + catalog GET **even on 127.0.0.1**; HTMX sends header; `POST …/allow`; GET `/health` unauthenticated. **No** `X-Aditus-Force`. Independent of PR-10.

### PR-10 — `feat(ApexOS-RS): opt-in Aditus plugin stanza and policy seeds (S7)`

- **Repo:** `~/Projects/ApexOS-RS` (**not** Aditus-RS)
- **Files:** `config/plugins.toml`, `config/policy.toml`, `install.sh`, `docs/aditus.md`, optional `tool_claim.rs`
- **Depends on:** PR-7 merged **and** a releasable `aditus-mcp` binary (field: plugin up — 10 tools). **Does not depend on PR-9.**
- **Changes:** `--aditus` / `APEXOS_ADITUS=1`; seed-if-absent; no `extra_inherit`; INSTALLED≠ACTIVE per **entry**; `"aditus_call" = "allow"` with Aditus `writes_enabled` documented.

### PR-11 — `test: end-to-end fixture gates (known-bad refused, pin_drift blocks, sidecar honesty)`

- **Files:** integration tests behind `#[cfg]` / ignored-without-bin; CI unit subset always on
- **Depends on:** PR-7
- **Changes:** Encode success metrics 3–8 as tests. Live HTTP optional `ADITUS_LIVE=1`.

### Notes on independence

- **PR-3 strictly after PR-2 on `main`.** Do not open it in parallel with PR-2.
- **PR-8 cancelled.** Secrets+audit live in PR-6.
- PR-4 ∥ PR-6 after PR-3; PR-9 ∥ PR-10 after PR-7.
- PR-10 **cannot** land in Aditus-RS.
- If PR-7 grows past a reviewable slice, split CLI vs MCP into two PRs (MCP first), each off `main`.

---

*Locked (rev 4 + OQ-1–7 → a). Ready for Launchpad S0. This document is not S0.*
