# AGENTS.md

Lean repository guide for AI CLI coding agents maintaining `mcpcheck-cli`.

## Architecture
- Pure Node.js ESM (`>=20`) with zero external runtime dependencies.
- `src/schema-check.js`: Cross-model MCP tool schema validator (Claude, OpenAI Strict, Gemini), context token-tax calculator, prompt-injection/secret scanner, deterministic schema normalizer (`fixManifest`), and canonical SHA-256 `agentgate.lock.json` exporter.
- `src/probe.js`: Live MCP server protocol prober over stdio (`spawn` with sanitized env, `shell: false`) and HTTP JSON-RPC (`https://` or loopback only, `redirect: 'error'`, no embedded URL credentials).
- `src/formatters.js`: Redacted text, JSON, GFM Markdown, self-contained HTML5 report, and JUnit XML formatters.
- `bin/mcpcheck.js`: Executable CLI (`check`, `fix`, `probe`, `--help`, `--version`) with symlink refusal (`lstatSync` + `O_NOFOLLOW`) and bounded I/O caps.
- `web/`: Client-side Cloudflare Workers browser compatibility and context-bloat workbench (`CSP: connect-src 'none'`, zero external CDN assets).
- `action.yml`: Reusable composite GitHub Action passing inputs strictly via `env:`.

## Verification Commands
```bash
npm test
npm run check
```

## Hard Guardrails
- Keep zero external runtime dependencies in `package.json`.
- Never log, return, or commit unredacted secrets, PEM blocks, or stack traces.
- Keep `web/` 100% self-contained with zero external scripts, fonts, or `innerHTML` sinks.
- Never widen `web/_headers` CSP beyond `connect-src 'none'`.
- Run `npm run check` before committing any change.
