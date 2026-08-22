# Aditus-RS backlog — slice ledger

A row gets its ✅ when the slice is **merged, deployed, and verified live** — not when tests
pass (house doctrine #5). Notes carry the date and the evidence.

## v1 (third-party airlock)

- [x] **S0 — bootstrap**: Launchpad stamp, CHARTER + design split from locked PRD, dual
  license, rustfmt-clean lib, CI, banner `01M0JJSB6ZA71H637PCMSGE96C` (2026-08-21)
- [x] **S1 — core**: types, trust transition table, SQLite v1 schema, FTS5 triggers,
  `scan_jobs` — merged 2026-08-21 PR #1
- [x] **S2 — Layer A**: sanitizer, SSRF, pre-sanitize pins, ingest caps, finding catalog
  — merged 2026-08-21 PR #2
- [x] **S3 — HTTP MCP proxy**: outbound try-list; pin_drift on tools/list — merged
  2026-08-21 PR #3
- [x] **S4 — OpenAPI**: 3.0 import, `writes_enabled` CLI gate, SSRF `servers` refused
  — merged 2026-08-21 PR #4
- [x] **S5 — skills + sidecar**: ingest + `skill_get` + SkillSpector CLI (`--no-llm`);
  sidecar-missing → `caution`/`incomplete` — merged 2026-08-21 PR #5
- [x] **S6 — MCP + CLI faces**: `aditus-mcp` / `aditus`; `system-check`; stdout sacred
  — merged 2026-08-21 PR #6
- [x] **S7 — ApexOS-RS** *(separate repo)*: opt-in `--aditus`, plugin stanza, policy
  seeds, `docs/aditus.md` — merged 2026-08-22 ApexOS-RS PR #399. Field
  `apexos-update --aditus` is operator (does not mint `/etc/aditus/token`).
- [x] **S8 — HTMX catalog**: `aditus serve` :8797; no token, no listen; Bearer even on
  loopback — merged 2026-08-21 PR #7
- [x] **e2e — success metrics 3–8**: named fixture gates (known-bad quarantined,
  pin_drift blocks call, sidecar honesty, FTS5, secrets omitted from MCP inspect)

PR merge order (all off `origin/main`, no stacks): S0 → S1 → S2 → S3-fixtures →
parallel S3-HTTP-MCP ∥ S5 → S4 → S6 → parallel S8 ∥ S7 → e2e. See `docs/PRD.md`
PR Plan (provenance). **PR-8 cancelled.** v1 ledger closed; post-v1 below.

## Post-v1 parking

Plan-of-record for the first three tracks: [`docs/post-v1.md`](docs/post-v1.md)
(2026-08-22). Default next code: **P-Index**. Stdio jumps the queue only if a
real `npx` origin is blocking field use. WASM waits on a `.wasm` author.

- [x] **P-Index** — pull-only JSON origin list + SHA-256 pin; off by default; never auto-allow
  — D32, CLI `index add|pull|ls`, this PR
- [x] **P-Jail** — `aditus-jail` Landlock profiles (feature `jail`); compose `apexos-confine` thinking
  — D33, this PR; spawn not hooked (P-Stdio)
- [x] **P-Stdio** — `kind=stdio_mcp`, Aditus-parented, no live `npx -y`
  — D34, this PR; build `--features jail` to spawn
- [x] **PV-4** — stdio pack fetch with integrity pin (`npm:` / `pypi:` / archive URL)
  — D35, this PR; `--pin` required; still no live `npx -y`; no `npm install`
- [ ] **P-WASM** — `tools/*.wasm` in wasmtime; native `*.py`/`*.sh` still never-exec
- EE unofficial-API escape hatch (EE repo)
- Session-scoped dynamic tools in agentd (ApexOS-RS)
- Layer B LLM via colony model (still spend-gated)
- Embeddings feature for catalog ANN
- OAuth2 for OpenAPI (EE already has this — do not fork it)
- Dedicated `aditus` systemd user + daemon key isolation
- Background pin monitors (v1 is lazy-on-call + explicit scan)
