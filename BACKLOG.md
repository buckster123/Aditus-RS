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
- [ ] **S7 — ApexOS-RS** *(separate repo, after S6 binary)*: opt-in `--aditus`, plugin
  stanza, policy seeds, `docs/aditus.md`
- [ ] **S8 — HTMX catalog**: `aditus serve` :8797; no token, no listen; Bearer even on
  loopback. Independent of S7 after S6.

PR merge order (all off `origin/main`, no stacks): S0 → S1 → S2 → S3-fixtures →
parallel S3-HTTP-MCP ∥ S5 → S4 → S6 → parallel S8 ∥ S7 → e2e. See `docs/PRD.md`
PR Plan (provenance). **PR-8 cancelled.**

## Post-v1 parking

- WASM skill-script jail (landlock/bubblewrap)
- Untrusted local stdio MCP in a locked-down jail (the `npx` vector)
- Remote index federation
- EE unofficial-API escape hatch (EE repo)
- Session-scoped dynamic tools in agentd (ApexOS-RS)
- Layer B LLM via colony model (still spend-gated)
- Embeddings feature for catalog ANN
- OAuth2 for OpenAPI (EE already has this — do not fork it)
- Dedicated `aditus` systemd user + daemon key isolation
- Background pin monitors (v1 is lazy-on-call + explicit scan)
