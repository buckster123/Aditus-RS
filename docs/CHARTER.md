# Aditus-RS — charter

> **The decisions log below is BINDING.** Amend it with a dated entry; never silently.
> Where this document and the code disagree, one of them is a bug — say which.
> Where a later doc and D1–Dn disagree, **D1–Dn win**.
>
> Wire/API/schema: [`design.md`](design.md). Provenance: [`PRD.md`](PRD.md)
> (locked 2026-08-21, rev 4 + OQ lock). After S0, this file + design supersede the PRD.
> Post-v1 first three tracks: [`post-v1.md`](post-v1.md) (plan-of-record 2026-08-22).
> D32 = P-Index. D33 = P-Jail. D34 = P-Stdio. D35 = PV-4 integrity-pinned fetch. Native skill scripts still never-exec (P-WASM).

## What this is

**Aditus-RS** is the colony's airlock for unverified third-party MCP / API / skill powers:
catalog, scanner, pin store, secret injector, and egress proxy behind MCP, CLI, and optional
HTTP. Garden name = vestibule (Latin *aditus*: approach, entrance, right of entry); crate
prefix `aditus`. Standalone is first-class; ApexOS-RS is a consumer, never the owner.

## What it is not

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

- **D32 — Remote origin index is pull-only, off by default, never auto-allow (2026-08-22).** Side table `indexes` (not `entries.kind`). Operator CLI `index add|pull|ls`. HTTPS WebPKI + SHA-256 document pin (TOFU if `--pin` omitted). Pin mismatch freezes the index and does **not** mutate origin rows. Pull enqueues scans; trust stays `discovered` until the operator `allow`s. Dropped lines do not auto-revoke. MCP cannot add or pull an index (same confused-deputy as `file://` add). No default URL in the binary. `stdio_mcp` / `file://` lines in a document are skipped. See [`post-v1.md`](post-v1.md) P-Index. *Why:* D10; supply-chain. *Rules out:* marketplace; auto-allow; Callosum gossip in this slice; live `npx` via an index.

- **D33 — Untrusted children require a compiled Landlock jail (2026-08-22).** Workspace crate `aditus-jail`. Cargo feature `jail` is **off** in the default binary. `spawn_preflight` fails closed with `not_compiled` (feature off) or `jail_unsupported` (no Landlock / `ADITUS_LANDLOCK=0`). Forbidden roots include `/etc/aditus/token`, `/etc/aditus/env`, `/var/lib/aditus/secrets` (parent), `docker.sock`, agentd/cerebro trees. One entry secret file may be granted; the parent secrets dir must not. `restrict` is one-way on the **child** after fork — never applied to `aditus-mcp` / agentd. Bubblewrap is optional, never required. See [`post-v1.md`](post-v1.md) P-Jail. *Why:* same-uid residual; compose `apexos-confine` thinking without an ApexOS workspace dep. *Rules out:* spawning `npx` without this gate; Landlock-on-the-parent; requiring `bwrap` on Nano.

- **D34 — Local stdio MCP is Aditus-parented, never an agentd plugin (2026-08-22).** New kind `stdio_mcp`. CLI-only path ingest. Explicit `--runtime node|python|binary`. Supervisor names `npx`/`uvx`/`pipx`/shells refuse with `untrusted_supervisor`. Spawn applies Landlock in the child after fork (`pre_exec`). `aditus_call` multiplexes NDJSON 2024-11-05. Tree hash + `tools_list_hash` pin; drift freezes and kills the child. Disable/revoke SIGTERM. Default binary (no `jail` feature) refuses add (`not_compiled`). Index documents still skip `stdio_mcp` lines. See [`post-v1.md`](post-v1.md) P-Stdio. *Why:* PRD pain #2; D4/D18. *Rules out:* live `npx -y`; extra `[[plugin]]`; MCP path add.

- **D35 — Stdio pack fetch is integrity-pinned HTTPS, never live `npx` (2026-08-22).** CLI `aditus add npm:name@ver|pypi:name==ver|<archive-url> --kind stdio_mcp --pin sha512-…|sha256:…`. Aditus GETs the tarball/wheel (default npmjs.org / pypi.org, or a SSRF-checked archive URL), verifies the digest, extracts under D27 caps, then the D34 local path. `--pin` is required (no TOFU). Version must be exact (no `latest` / range). Never exec `npm`/`npx`/`uvx`/`pipx`/`npm pack` to fetch or install — no `node_modules` install. Residual: a pack without vendored deps may fail handshake; vendor a tree (D34 path) if you need deps. MCP/API cannot add. See [`post-v1.md`](post-v1.md) PV-4. *Why:* OQ-PV2 (a); supply-chain. *Rules out:* live `npx -y`; `npm ci`; floating tags; TOFU of executable packs.

---

## Phases

Each with a checkable "done when" gate.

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

## Deliberately out of v1

Each with the reason, so a future reader knows it was a decision and not an oversight.

**Permanently out**

- Agent runtime / soul / agentd — wrong layer.
- Occipital reader / Cerebro memory / EE certified connectors — compose, don't reimplement.
- Rewrite or vendoring of NVIDIA SkillSpector.
- Skill marketplace (payments, public ratings, default remote index).
- Untrusted local stdio MCP binaries (`npx` / `uvx` / `pipx`).
- Automatic promotion of third-party tools into ApexOS core.
- Auto-copy of skills into soul / skills directories (MP1).
- General-purpose DLP for the colony.

**Out of v1, honestly deferred** (from post-v1 parking)

Plan-of-record for the first three: [`post-v1.md`](post-v1.md) (2026-08-22).
Un-mixes the old “WASM (landlock/bubblewrap)” bullet. Build order: index →
jail+stdio → WASM components. D3/D9/D10 stay in force until those slices land.

- WASM skill-script jail → **P-WASM**: `tools/*.wasm` in wasmtime; native scripts still never-exec
- Untrusted **local stdio MCP** in a locked-down jail (the `npx` vector) → **P-Stdio** + **P-Jail**
- Remote index federation → **P-Index**: pull-only JSON + document pin; not a marketplace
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

## Success metrics

Checkable, not vanity. Full list in the PRD; S0 does not implement them.

1. ApexOS core plugin count does not grow per third-party API — still one `id=aditus`.
2. Add / scan / enable / call / revoke without restarting agentd beyond the initial plugin spawn.
3. Known-bad fixture (HTML comment + `curl|bash`) refused by Layer A without SkillSpector.
4. Pin drift blocks `aditus_call`.
5. Missing SkillSpector is a stated degrade, never false SAFE.
6. Nano: FTS5 search, no Python.
7. Secrets never in MCP inspect or info logs.
8. Sidecar-missing scan lands in `caution` / `incomplete`.

## Amendments

- **2026-08-21** — PRD drafted for lock-in. Launchpad not yet stamped. D1–D30 recorded.
- **2026-08-21 (rev 2)** — Review issues 1–20: two-phase allow/enable (D6 table); complete SQLite v1; outbound MCP wire; pre-sanitize pins + WebPKI (D7); OpenAPI `writes_enabled` (D31); CLI-only `--force`; `aditus_add` enqueue; slug/idempotency; Layer A finding catalog; S7∥S8 after S6; drop PR-8; SkillSpector `nv_build` citation; Docker CLI-only; OpenAPI 3.0 guarantee; gix abort; core I/O-behind-traits; no “Launchpad” for the enabled set; MCP inspect omits secret heads.
- **2026-08-21 (rev 3)** — Second-pass issues 1–7: D25 no-token-no-listen + Bearer on mutating HTTP even on loopback; job runner per face (CLI pumps unless `--async`); rescan of `allowed` stays `allowed` (`frozen=1`); MCP `already_enabled`; CLI `--allow-http`/`--allow-private`/`entry patch`; `safe_to_install` scanner-only; D3 OpenAPI 3.0; `writes disable` + `classify_failed` in the table.
- **2026-08-21 (rev 4)** — Unfreeze is `enable` after clean rescan (`frozen=1` + pins mismatch → `pin_drift`; after `--refresh` → `frozen=0`). `prior_trust=caution|quarantined` clean landing → `caution`. Token file `/etc/aditus/token` 0600 split from `/etc/aditus/env` 0640 knobs; MCP skips `ADITUS_TOKEN`.
- **2026-08-21 (OQ lock)** — André locked **OQ-1–7 to (a)**: bind `127.0.0.1:8797`; S8 lean HTMX non-blocking for S6; `aditus serve` not required on Pi; accept yolo residual on already-allowed HTTP MCP; Layer B skills-only in v1; `gix` only; `ADITUS_ENABLE_REQUIRES_LAYER_B=0`. D24/D25 already matched (a). Ready for Launchpad S0.
- **2026-08-21 (S0)** — Launchpad stamp. CHARTER + design split from the locked PRD. Workspace `license = "MIT OR Apache-2.0"`. Banner job `01M0JJSB6ZA71H637PCMSGE96C`. This file + `design.md` supersede `PRD.md`.
- **2026-08-22 (post-v1 plan)** — First three deferred tracks planned in [`post-v1.md`](post-v1.md). Does **not** amend D3/D9/D10. v1 still never-exec, never-npx, index off. Numbered D32+ appear when a slice opens.
- **2026-08-22 (D32)** — P-Index lands: pull-only `indexes` table, SHA-256 document pin, CLI `index add|pull|ls`, MCP cannot add. Default binary still has no index URL.
- **2026-08-22 (D33)** — P-Jail: `aditus-jail` Landlock crate, feature `jail` off by default, fail-closed `spawn_preflight`, no untrusted exec hooked yet.
- **2026-08-22 (D34)** — P-Stdio: `kind=stdio_mcp`, Aditus-parented jailed child, CLI path + `--runtime`, no `npx`/`uvx`/`pipx`, `aditus_call` NDJSON, pin_drift kills.
- **2026-08-22 (D35)** — PV-4: integrity-pinned `npm:`/`pypi:`/archive fetch; `--pin` required; still no live `npx -y`; no `npm install`.

---

