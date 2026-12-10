# Cross-Model Schema Remediation and MCP Audit Sprint Guide (`mcpcheck-cli`)

This guide maps `mcpcheck check`, `fix`, and `probe` diagnostics to remediation steps across frontier LLM tool callers and fixed-scope Pull Request audit sprints.

## 1. Remediating Cross-Model Incompatibilities

| Finding Category | Typical Failure Mechanism | Remediation Workflow |
|---|---|---|
| **Claude Compatibility** | Invalid tool name outside `^[a-zA-Z0-9_-]{1,64}$`, root schema `type` not `"object"`, or schema nesting depth `> 6` | Rename tools to match `^[a-zA-Z0-9_-]{1,64}$`, keep root `inputSchema.type` as `"object"`, and flatten nested objects to depth `<= 6`. |
| **OpenAI Strict Mode** | Object schemas missing `additionalProperties: false`, local `$ref` pointers, optional keys absent from `required`, or `oneOf`/`not`/`patternProperties`/`dependentRequired` | Run `node ./bin/mcpcheck.js fix tools.json --out tools.fixed.json` to add `additionalProperties: false` and inline local `$ref`s automatically; manually flatten `oneOf`, `patternProperties`, and optional-key requirements. |
| **Gemini Tool Calling** | Unsupported `$schema`, `$defs`, `definitions`, `$ref`, `const`, `patternProperties`, object-valued `additionalProperties`, union `type` arrays, or bare `array` nodes missing `items` | Run `fix` to strip `$schema`/`$defs`/`definitions`/`const`, normalize union `type` arrays, set `additionalProperties: false`, add missing `items`, and inline local `$ref`s; manually flatten `patternProperties` and `oneOf`/`anyOf`. |
| **Context Token Tax** | Large `tools/list` definitions exceeding per-tool (`>= 450` medium / `>= 800` high tokens) or total catalog (`>= 6,000` medium / `>= 12,000` high tokens) budgets | Condense verbose parameter prose into crisp imperative descriptions and prune unused debug fields before shipping. |
| **Tool Poisoning & Secrets** | Hidden Unicode bidirectional characters or prompt-injection/secret-leak strings inside tool descriptions | Run `fix` to strip bidi control characters, remove leaked credentials immediately, and enforce `--fail-on high` in GitHub Actions (`action.yml`). |

## 2. Deterministic CI Locks and Live Probes

1. Generate a canonical baseline lockfile with `node ./bin/mcpcheck.js check tools.json --export-lock agentgate.lock.json` so unreviewed schema drift breaks CI immediately.
2. Verify live servers safely over stdio (`probe --cmd ...` with sanitized env) or local/HTTPS endpoints without exposing production API keys or following redirects.

## 3. Fixed-Scope PR MCP Audit Sprint (`$399` / `$1,500`)

1. **Zero remote API keys required:** Audit static `tools.json` manifests or local stdio mock servers on a GitHub PR branch without production secrets.
2. **Concrete deliverables (`<= 15` tools on Starter `$399`):** Deterministic before/after compatibility matrix (`--html`, `--markdown`, `--junit`), normalized tool definitions, and committed `agentgate.lock.json` CI gate.
3. **Service billing:** Bill fixed service engagements via Stripe Payment Links or Contra, never Polar.sh.
