<div align="center">

<img src="assets/banner.jpg" alt="Aditus-RS" width="100%">

<h1>Aditus-RS</h1>

<p><strong>The airlock.</strong><br>
Index, vet, pin, and proxy unverified HTTP-MCPs, OpenAPI APIs, and skill packages
so the agent core stays lean.</p>

<p>
<img alt="license" src="https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue">
<img alt="rust" src="https://img.shields.io/badge/rust-2021-orange?logo=rust&logoColor=white">
<img alt="ci" src="https://img.shields.io/github/actions/workflow/status/buckster123/Aditus-RS/ci.yml?label=ci">
<img alt="status" src="https://img.shields.io/badge/status-v0.1%20%C2%B7%20four--face-brightgreen">
</p>

</div>

---

> [!NOTE]
> Third-party skills and remote MCPs are a known bad neighbourhood (prompt injection,
> tool poisoning, rug-pulls). Aditus is **best-effort defense in depth, not a sandbox,
> not a proof of safety.** Incomplete scans are first-class states — never a fake SAFE.

## What it is

A standalone Rust workspace (core lib + MCP + CLI + HTTP) that is the colony's
vestibule for capabilities that should **not** be compiled into ApexOS-RS or forked as
first-party plugins. ApexOS sees **one** stdio plugin. Upstream tools are invoked through
`aditus_call`, not dumped into the agent's tool list.

Vetting is two-layer: always-on Rust (Nano, no Python required) plus an optional
[NVIDIA SkillSpector](https://github.com/NVIDIA/SkillSpector) sidecar (`--no-llm` default).

## Install

```sh
git clone https://github.com/buckster123/Aditus-RS
cd Aditus-RS
cargo build --release --workspace
```

Binaries: `aditus` (CLI), `aditus-mcp` (stdio 2024-11-05), `aditus serve` (127.0.0.1:8797).
ApexOS-RS opt-in: `apexos-update --aditus` (or `APEXOS_ADITUS=1`).

## Use

```sh
aditus system-check
aditus add https://example.invalid/mcp --kind http_mcp
aditus allow <id>
aditus enable <id>
aditus index add https://example.invalid/aditus-index.json --pin sha256:…
aditus index pull
# local stdio MCP (needs `--features jail` on the build):
aditus add ./vendor/some-mcp/main.py --kind stdio_mcp --runtime python
# integrity-pinned npm pack (still no live npx):
aditus add npm:@scope/pkg@1.2.3 --kind stdio_mcp --runtime node --pin sha512-…
# stdio plugin (agentd):
aditus-mcp
# lean catalog (needs /etc/aditus/token 0600 — no token, no listen):
aditus serve
```

## How it works

The agent never talks to third-party origins. Aditus holds URLs and secrets, scans,
pins content hashes, and proxies. Operator `allow` is a human gate; MCP cannot allow.
See [`docs/design.md`](docs/design.md).

## Docs

| File | What's in it |
|------|--------------|
| [`docs/CHARTER.md`](docs/CHARTER.md) | Binding decisions D1–D35, phases, scope fence |
| [`docs/design.md`](docs/design.md) | The contract — wire format, API, schema, invariants |
| [`docs/post-v1.md`](docs/post-v1.md) | Plan-of-record: index, stdio jail, WASM skill tools |
| [`BACKLOG.md`](BACKLOG.md) | Slice ledger — what's shipped, what's next |
| [`docs/PRD.md`](docs/PRD.md) | Provenance (superseded by charter + design) |

## License

MIT OR Apache-2.0 — see [LICENSE](LICENSE), [LICENSE-MIT](LICENSE-MIT),
[LICENSE-APACHE](LICENSE-APACHE).

<sub>Banner generated with <a href="https://github.com/buckster123/Imaginarium-RS">Imaginarium-RS</a> (job <code>01M0JJSB6ZA71H637PCMSGE96C</code>). Spare candidate <code>01M0JJSB6ZRVCDC8D9BAZJG8TN</code>.</sub>
