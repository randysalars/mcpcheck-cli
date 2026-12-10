# Cross-Model Schema Remediation and MCP Audit Sprint Guide (`mcpcheck-cli`)

This guide maps `mcpcheck check`, `fix`, and `probe` diagnostics to remediation steps across frontier LLM tool callers and fixed-scope Pull Request audit sprints.

## 1. Remediating Cross-Model Incompatibilities

| Finding Category | Typical Failure Mechanism | Remediation Workflow |
|---|---|---|
| **OpenAI Strict Mode** | Object schemas missing `additionalProperties: false`, optional keys absent from `required`, or `oneOf`/`$ref` nodes | Run `node ./bin/mcpcheck.js fix tools.json --out tools.fixed.json` and commit explicit strict schema shapes. |
| **Gemini Tool Calling** | Unsupported `$schema`, `$defs`, `const`, union `type: ["string", "null"]` arrays, or bare `array` nodes missing `items` | Strip JSON Schema draft meta-keys, flatten union arrays, and declare explicit `items` definitions for every array parameter. |
| **Context Token Tax** | Oversized `tools/list` descriptions consuming 8,000+ session tokens per turn | Condense verbose parameter prose into crisp imperative descriptions and prune unused debug fields before shipping. |
| **Tool Poisoning & Secrets** | Hidden Unicode bidirectional characters or prompt-injection/secret-leak strings inside tool descriptions | Strip bidi/control characters, remove leaked credentials immediately, and enforce `--fail-on high` in GitHub Actions (`action.yml`). |

## 2. Deterministic CI Locks and Live Probes

1. Generate a canonical baseline lockfile with `node ./bin/mcpcheck.js check tools.json --export-lock agentgate.lock.json` so unreviewed schema drift breaks CI immediately.
2. Verify live servers safely over stdio (`probe --cmd ...` with sanitized env) or local/HTTPS endpoints without exposing production API keys or following redirects.

## 3. Fixed-Scope PR MCP Audit Sprint (`$399` / `$1,500`)

1. **Zero remote API keys required:** Audit static `tools.json` manifests or local stdio mock servers on a GitHub PR branch without production secrets.
2. **Concrete deliverables (`<= 15` tools on Starter `$399`):** Deterministic before/after compatibility matrix (`--html`, `--markdown`, `--junit`), normalized tool definitions, and committed `agentgate.lock.json` CI gate.
3. **Service billing:** Bill fixed service engagements via Stripe Payment Links or Contra, never Polar.sh.
