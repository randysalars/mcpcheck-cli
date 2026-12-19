# mcpcheck-cli

Zero-dependency MCP server contract tester, Claude/OpenAI Strict/Gemini tool schema compatibility checker, context token-tax analyzer, deterministic schema auto-fixer, and `agentgate.lock.json` exporter.

- **Live Zero-Upload Browser Workbench:** https://mcpcheck.salars.net (`CSP: connect-src 'none'`, zero uploads)
- **Companion Agent-Ops Suite:** [AgentOps Kit Hub](https://agentops.salars.net), [agentgate-cli](https://github.com/randysalars/agentgate-cli) ([Live](https://agentgate.salars.net)), [agentgate-relay](https://github.com/randysalars/agentgate-relay) ([Live](https://relay.salars.net)), and [swarmtrace-cli](https://github.com/randysalars/swarmtrace-cli) ([Live](https://swarmtrace.salars.net))
- **Run Immediately via GitHub:** `npx git+https://github.com/randysalars/mcpcheck-cli.git check tools.json`

## Why MCPCheck Exists

MCP servers frequently break silently across frontier LLM providers or burn thousands of hidden context tokens before a user asks their first question:
- **OpenAI Strict Mode** rejects object schemas missing `additionalProperties: false`, optional fields missing from `required`, or `oneOf`/`$ref` constructs.
- **Gemini Tool Calling** rejects `$schema`, `$defs`, `const`, union `type: ["string", "null"]` arrays, and bare `array` nodes missing `items`.
- **Bloated `tools/list` definitions** inject 8,000 to 20,000 tokens into every turn of every session.
- **Tool poisoning** embeds hidden Unicode bidi characters or secret-exfiltration instructions inside tool descriptions.

MCPCheck validates manifests offline or probes live stdio/HTTP MCP servers directly, auto-fixes common cross-model schema defects, and exports canonical SHA-256 `agentgate.lock.json` baselines.

## Quick Start

```bash
# Audit an offline tools/list JSON manifest for Claude, OpenAI Strict, and Gemini
node ./bin/mcpcheck.js check tools.json --fail-on high

# Output offline HTML5 compatibility report, Markdown matrix, or JUnit XML
node ./bin/mcpcheck.js check tools.json --html > mcpcheck-report.html
node ./bin/mcpcheck.js check tools.json --markdown > summary.md
node ./bin/mcpcheck.js check tools.json --junit > mcpcheck-junit.xml
node ./bin/mcpcheck.js check tools.json --export-lock agentgate.lock.json

# Auto-fix common cross-model schema issues deterministically
node ./bin/mcpcheck.js fix tools.json --out tools.fixed.json

# Probe a live stdio MCP server (handshake + tools/list + lockfile export)
node ./bin/mcpcheck.js probe --cmd npx --arg -y --arg @modelcontextprotocol/server-filesystem@0.6.2 --arg . --export-lock agentgate.lock.json

# Probe a live HTTPS MCP server
node ./bin/mcpcheck.js probe --url https://mcp.example.com/rpc --auth-token-env MCP_TOKEN --fail-on high
```

## GitHub Action Usage

```yaml
- uses: randysalars/mcpcheck-cli@v0.1.0
  with:
    tools-file: mcp/tools.json
    server-name: my-mcp-server
    fail-on: high
    html-file: mcpcheck-report.html
    junit-file: mcpcheck-junit.xml
    export-lock: agentgate.lock.json
    github-summary: 'true'
```

## Security and Privacy Guarantees

- **Zero External Runtime Dependencies:** Pure Node.js ESM (`>=20`) built-in modules only.
- **Zero-Upload Browser Workbench:** `web/_headers` enforces `Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'none'`.
- **Safe Live Probing:** Stdio probing spawns with `shell: false` and strips sensitive environment variables; HTTP probing rejects non-HTTPS remote URLs, embedded URL credentials, and redirects (`redirect: 'error'`).
- **Symlink & Size Guards:** Input reads enforce a 10 MiB cap and refuse symlinks via `lstatSync` + `O_NOFOLLOW`; output writes enforce 5 MiB (`1 MiB` for `GITHUB_STEP_SUMMARY`).

## Local Verification

```bash
npm test
npm run check
```

## Remediation & Sprint Guide

See [`docs/schema-remediation-and-sprint-guide.md`](docs/schema-remediation-and-sprint-guide.md) for cross-model schema fixes and fixed-scope PR audit sprint guidelines.
