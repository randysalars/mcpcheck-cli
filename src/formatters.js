/**
 * Redacted report formatters: Text, JSON, GFM Markdown, offline HTML5, and JUnit XML.
 * Pure Node.js ESM, zero external dependencies.
 */

import { redactDeep, redactSecrets } from './schema-check.js';

function cleanStr(val) {
  return redactSecrets(val == null ? '' : String(val));
}

function escapeHtml(value) {
  return cleanStr(value)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function escapeXml(value) {
  const cleaned = cleanStr(value).replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\uFFFE\uFFFF]/g, '');
  return cleaned
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

function escapeMdCell(value) {
  return cleanStr(value)
    .replace(/\r?\n+/g, ' ')
    .replace(/\|/g, '\\|')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
}

function padRight(str, width) {
  const s = String(str);
  return s.length >= width ? s : s + ' '.repeat(width - s.length);
}

/**
 * Formats a check/probe report as human-readable redacted plain text.
 * @param {object} report
 * @param {object|null} [probeMeta]
 * @returns {string}
 */
export function formatCheckText(report, probeMeta = null) {
  const summary = report?.summary || { critical: 0, high: 0, medium: 0, low: 0, total: 0 };
  const compat = report?.compatibilitySummary || {
    claude: { passed: 0, failed: 0 },
    openaiStrict: { passed: 0, failed: 0 },
    gemini: { passed: 0, failed: 0 },
  };
  const tax = report?.tokenTax || {
    totalTokens: 0,
    avgTokensPerTool: 0,
    maxToolTokens: 0,
    heaviestTool: null,
    costPer1kSessionsUsd: { opus: 0, sonnet: 0, flash: 0 },
  };
  const perTool = Array.isArray(report?.perTool) ? report.perTool : [];
  const findings = Array.isArray(report?.findings) ? report.findings : [];

  const lines = [];
  lines.push('mcpcheck Compatibility & Security Report');
  lines.push(`Server:   ${cleanStr(report?.server || 'default')}`);
  lines.push(`Tools:    ${report?.toolCount ?? 0}`);
  lines.push(`Score:    ${report?.score ?? 100}/100 (Grade ${cleanStr(report?.grade || 'A')})`);
  lines.push(
    `Findings: ${summary.total} (critical: ${summary.critical}, high: ${summary.high}, medium: ${summary.medium}, low: ${summary.low})`,
  );

  if (probeMeta && probeMeta.handshake) {
    const hs = probeMeta.handshake;
    lines.push('');
    lines.push('Live Probe:');
    lines.push(
      `  Transport: ${cleanStr(probeMeta.transport || 'unknown')} | Protocol: ${cleanStr(hs.protocolVersion || 'unknown')}`,
    );
    lines.push(
      `  Server:    ${cleanStr(hs.serverInfo?.name || 'unknown')} ${cleanStr(hs.serverInfo?.version || '')}`.trimEnd(),
    );
    lines.push(`  Timings:   initialize=${hs.initializeMs ?? 0}ms, tools/list=${hs.toolsListMs ?? 0}ms`);
    if (probeMeta.fuzzResult) {
      const fz = probeMeta.fuzzResult;
      lines.push(
        `  Fuzz (${cleanStr(fz.tool)}): ${fz.handledCleanly ? 'PASS (clean error)' : 'FAIL (unclean response)'}`,
      );
    }
  }

  lines.push('');
  lines.push('Compatibility Matrix (Claude | OpenAI Strict | Gemini):');
  lines.push(
    `  Summary: Claude ${compat.claude.passed}/${compat.claude.passed + compat.claude.failed} | OpenAI Strict ${compat.openaiStrict.passed}/${compat.openaiStrict.passed + compat.openaiStrict.failed} | Gemini ${compat.gemini.passed}/${compat.gemini.passed + compat.gemini.failed}`,
  );
  if (perTool.length > 0) {
    let maxNameLen = 12;
    for (const t of perTool) {
      const len = cleanStr(t.name).length;
      if (len > maxNameLen) maxNameLen = Math.min(len, 40);
    }
    lines.push(`  ${padRight('Tool', maxNameLen)}  Tokens  Claude  OpenAI Strict  Gemini`);
    for (const t of perTool) {
      const c = t.compatibility?.claude ? 'PASS  ' : 'FAIL  ';
      const o = t.compatibility?.openaiStrict ? 'PASS         ' : 'FAIL         ';
      const g = t.compatibility?.gemini ? 'PASS  ' : 'FAIL  ';
      lines.push(
        `  ${padRight(cleanStr(t.name).slice(0, 40), maxNameLen)}  ${padRight(String(t.tokens ?? 0), 6)}  ${c}  ${o}  ${g}`,
      );
    }
  }

  lines.push('');
  lines.push('Context Token Tax:');
  lines.push(
    `  Total: ${tax.totalTokens} tokens | Avg: ${tax.avgTokensPerTool}/tool | Max: ${tax.maxToolTokens} (${cleanStr(tax.heaviestTool || 'n/a')})`,
  );
  lines.push(
    `  Est. Cost / 1,000 20-turn sessions: Opus $${tax.costPer1kSessionsUsd?.opus?.toFixed?.(2) ?? '0.00'} | Sonnet $${tax.costPer1kSessionsUsd?.sonnet?.toFixed?.(2) ?? '0.00'} | Flash $${tax.costPer1kSessionsUsd?.flash?.toFixed?.(2) ?? '0.00'}`,
  );

  if (findings.length === 0) {
    lines.push('');
    lines.push('No issues detected.');
    return lines.join('\n');
  }

  lines.push('');
  lines.push('Findings:');
  for (const f of findings) {
    lines.push(`  [${String(f.severity || 'low').toUpperCase()}] ${cleanStr(f.id)} (${cleanStr(f.tool)}): ${cleanStr(f.title)}`);
    if (f.detail) lines.push(`    Detail:      ${cleanStr(f.detail)}`);
    if (f.match) lines.push(`    Match:       ${cleanStr(f.match)}`);
    if (f.remediation) lines.push(`    Remediation: ${cleanStr(f.remediation)}`);
  }

  return lines.join('\n');
}

/**
 * Formats a check/probe report as redacted formatted JSON.
 * @param {object} report
 * @param {object|null} [probeMeta]
 * @returns {string}
 */
export function formatCheckJson(report, probeMeta = null) {
  const payload = probeMeta ? { ...report, probe: probeMeta } : report;
  return JSON.stringify(redactDeep(payload), null, 2);
}

/**
 * Formats a check/probe report as redacted GFM Markdown (ready for GITHUB_STEP_SUMMARY).
 * @param {object} report
 * @param {object|null} [probeMeta]
 * @returns {string}
 */
export function formatCheckMarkdown(report, probeMeta = null) {
  const summary = report?.summary || { critical: 0, high: 0, medium: 0, low: 0, total: 0 };
  const compat = report?.compatibilitySummary || {
    claude: { passed: 0, failed: 0 },
    openaiStrict: { passed: 0, failed: 0 },
    gemini: { passed: 0, failed: 0 },
  };
  const tax = report?.tokenTax || {
    totalTokens: 0,
    avgTokensPerTool: 0,
    maxToolTokens: 0,
    heaviestTool: null,
    costPer1kSessionsUsd: { opus: 0, sonnet: 0, flash: 0 },
  };
  const perTool = Array.isArray(report?.perTool) ? report.perTool : [];
  const findings = Array.isArray(report?.findings) ? report.findings : [];

  const lines = [];
  lines.push(`## mcpcheck Report — ${escapeMdCell(report?.server || 'default')}`);
  lines.push('');
  lines.push(`**Score:** ${report?.score ?? 100}/100 (Grade **${escapeMdCell(report?.grade || 'A')}**) · **Tools:** ${report?.toolCount ?? 0} · **Findings:** ${summary.total} (Critical: ${summary.critical}, High: ${summary.high}, Medium: ${summary.medium}, Low: ${summary.low})`);

  if (probeMeta && probeMeta.handshake) {
    const hs = probeMeta.handshake;
    lines.push('');
    lines.push(`**Live Probe (${escapeMdCell(probeMeta.transport || 'unknown')}):** \`${escapeMdCell(hs.serverInfo?.name || 'unknown')}\` (${escapeMdCell(hs.protocolVersion || '')}) · init \`${hs.initializeMs ?? 0}ms\` · tools/list \`${hs.toolsListMs ?? 0}ms\``);
    if (probeMeta.fuzzResult) {
      lines.push(`· Fuzz \`${escapeMdCell(probeMeta.fuzzResult.tool)}\`: ${probeMeta.fuzzResult.handledCleanly ? 'PASS' : 'FAIL'}`);
    }
  }

  lines.push('');
  lines.push('### Cross-Model Compatibility Matrix');
  lines.push('');
  lines.push('| Model | Passed | Failed |');
  lines.push('| --- | ---: | ---: |');
  lines.push(`| Claude | ${compat.claude.passed} | ${compat.claude.failed} |`);
  lines.push(`| OpenAI Strict | ${compat.openaiStrict.passed} | ${compat.openaiStrict.failed} |`);
  lines.push(`| Gemini | ${compat.gemini.passed} | ${compat.gemini.failed} |`);

  if (perTool.length > 0) {
    lines.push('');
    lines.push('| Tool | Tokens | Claude | OpenAI Strict | Gemini |');
    lines.push('| --- | ---: | :---: | :---: | :---: |');
    for (const t of perTool) {
      lines.push(
        `| \`${escapeMdCell(t.name)}\` | ${t.tokens ?? 0} | ${t.compatibility?.claude ? 'PASS' : 'FAIL'} | ${t.compatibility?.openaiStrict ? 'PASS' : 'FAIL'} | ${t.compatibility?.gemini ? 'PASS' : 'FAIL'} |`,
      );
    }
  }

  lines.push('');
  lines.push('### Context Token Tax');
  lines.push('');
  lines.push('| Metric | Value |');
  lines.push('| --- | --- |');
  lines.push(`| Total \`tools/list\` Tokens | ${tax.totalTokens} |`);
  lines.push(`| Avg Tokens / Tool | ${tax.avgTokensPerTool} |`);
  lines.push(`| Heaviest Tool | \`${escapeMdCell(tax.heaviestTool || 'n/a')}\` (${tax.maxToolTokens} tokens) |`);
  lines.push(`| Opus Cost (1k × 20-turn sessions) | $${(tax.costPer1kSessionsUsd?.opus ?? 0).toFixed(2)} |`);
  lines.push(`| Sonnet Cost (1k × 20-turn sessions) | $${(tax.costPer1kSessionsUsd?.sonnet ?? 0).toFixed(2)} |`);
  lines.push(`| Flash Cost (1k × 20-turn sessions) | $${(tax.costPer1kSessionsUsd?.flash ?? 0).toFixed(2)} |`);

  lines.push('');
  lines.push('### Findings');
  lines.push('');
  if (findings.length === 0) {
    lines.push('No issues detected.');
  } else {
    lines.push('| Severity | Rule | Tool | Title | Detail |');
    lines.push('| --- | --- | --- | --- | --- |');
    for (const f of findings) {
      lines.push(
        `| **${escapeMdCell(String(f.severity || 'low').toUpperCase())}** | \`${escapeMdCell(f.id)}\` | \`${escapeMdCell(f.tool)}\` | ${escapeMdCell(f.title)} | ${escapeMdCell(f.detail || '')} |`,
      );
    }
  }

  return lines.join('\n');
}

/**
 * Formats a self-contained obsidian dark HTML5 report (zero scripts, zero external CDNs).
 * @param {object} report
 * @param {{ version?: string, probeMeta?: object|null }} [options]
 * @returns {string}
 */
export function formatCheckHtml(report, { version = '0.1.0', probeMeta = null } = {}) {
  const summary = report?.summary || { critical: 0, high: 0, medium: 0, low: 0, total: 0 };
  const compat = report?.compatibilitySummary || {
    claude: { passed: 0, failed: 0 },
    openaiStrict: { passed: 0, failed: 0 },
    gemini: { passed: 0, failed: 0 },
  };
  const tax = report?.tokenTax || {
    totalTokens: 0,
    avgTokensPerTool: 0,
    maxToolTokens: 0,
    heaviestTool: null,
    costPer1kSessionsUsd: { opus: 0, sonnet: 0, flash: 0 },
  };
  const perTool = Array.isArray(report?.perTool) ? report.perTool : [];
  const findings = Array.isArray(report?.findings) ? report.findings : [];

  let barMax = 1;
  for (const t of perTool) {
    if ((t.tokens || 0) > barMax) barMax = t.tokens;
  }

  const badge = (ok, label) =>
    `<span class="badge ${ok ? 'badge-pass' : 'badge-fail'}">${escapeHtml(label)}: ${ok ? 'PASS' : 'FAIL'}</span>`;

  const toolRows = perTool
    .map((t) => {
      const pct = Math.max(2, Math.min(100, Math.round(((t.tokens || 0) / barMax) * 100)));
      const barColor = (t.tokens || 0) >= 800 ? '#f85149' : (t.tokens || 0) >= 450 ? '#d29922' : '#3fb950';
      return `<tr>
        <td><code>${escapeHtml(t.name)}</code></td>
        <td class="num">${t.tokens ?? 0}</td>
        <td class="bar-cell"><div class="bar-track"><div class="bar-fill" style="width:${pct}%;background:${barColor}"></div></div></td>
        <td>${badge(Boolean(t.compatibility?.claude), 'Claude')} ${badge(Boolean(t.compatibility?.openaiStrict), 'OpenAI')} ${badge(Boolean(t.compatibility?.gemini), 'Gemini')}</td>
      </tr>`;
    })
    .join('\n');

  const findingRows = findings
    .map((f) => {
      const sev = String(f.severity || 'low').toLowerCase();
      return `<tr>
        <td><span class="sev sev-${escapeHtml(sev)}">${escapeHtml(sev.toUpperCase())}</span></td>
        <td><code>${escapeHtml(f.id)}</code></td>
        <td><code>${escapeHtml(f.tool)}</code></td>
        <td><strong>${escapeHtml(f.title)}</strong><div class="muted">${escapeHtml(f.detail || '')}</div>${f.match ? `<div class="match">Match: <code>${escapeHtml(f.match)}</code></div>` : ''}</td>
        <td class="muted">${escapeHtml(f.remediation || '')}</td>
      </tr>`;
    })
    .join('\n');

  const probeBanner =
    probeMeta && probeMeta.handshake
      ? `<section class="card">
          <h2>Live Probe Telemetry</h2>
          <p class="muted">
            Transport: <strong>${escapeHtml(probeMeta.transport || 'unknown')}</strong> &middot;
            Protocol: <code>${escapeHtml(probeMeta.handshake.protocolVersion || 'unknown')}</code> &middot;
            Server: <strong>${escapeHtml(probeMeta.handshake.serverInfo?.name || 'unknown')}</strong> &middot;
            initialize: <strong>${probeMeta.handshake.initializeMs ?? 0}ms</strong> &middot;
            tools/list: <strong>${probeMeta.handshake.toolsListMs ?? 0}ms</strong>
            ${probeMeta.fuzzResult ? ` &middot; Fuzz (${escapeHtml(probeMeta.fuzzResult.tool)}): <strong>${probeMeta.fuzzResult.handledCleanly ? 'PASS' : 'FAIL'}</strong>` : ''}
          </p>
        </section>`
      : '';

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>mcpcheck Report - ${escapeHtml(report?.server || 'default')}</title>
<style>
  :root { color-scheme: dark; --bg: #0b0e14; --card: #121722; --border: #232a3b; --text: #e6edf3; --muted: #8b949e; --accent: #58a6ff; --pass: #3fb950; --fail: #f85149; --warn: #d29922; }
  * { box-sizing: border-box; }
  body { margin: 0; padding: 24px; font-family: ui-sans-serif, system-ui, -apple-system, sans-serif; background: var(--bg); color: var(--text); line-height: 1.5; }
  .wrap { max-width: 1120px; margin: 0 auto; display: grid; gap: 18px; }
  .card { background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 18px 20px; }
  h1, h2 { margin: 0 0 10px; font-weight: 600; }
  h1 { font-size: 1.4rem; }
  h2 { font-size: 1.05rem; color: var(--accent); }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 12px; }
  .stat { background: #0e131d; border: 1px solid var(--border); border-radius: 8px; padding: 12px 14px; }
  .stat .label { font-size: 0.78rem; color: var(--muted); text-transform: uppercase; letter-spacing: 0.04em; }
  .stat .val { font-size: 1.35rem; font-weight: 700; margin-top: 4px; }
  table { width: 100%; border-collapse: collapse; font-size: 0.9rem; }
  th, td { text-align: left; padding: 10px 8px; border-bottom: 1px solid var(--border); vertical-align: top; }
  th { color: var(--muted); font-weight: 600; font-size: 0.8rem; text-transform: uppercase; }
  td.num { text-align: right; font-variant-numeric: tabular-nums; }
  .bar-cell { width: 220px; }
  .bar-track { height: 10px; background: #1c2333; border-radius: 999px; overflow: hidden; }
  .bar-fill { height: 100%; border-radius: 999px; }
  .badge { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 0.75rem; font-weight: 600; margin-right: 4px; }
  .badge-pass { background: rgba(63,185,80,0.16); color: var(--pass); border: 1px solid rgba(63,185,80,0.35); }
  .badge-fail { background: rgba(248,81,73,0.16); color: var(--fail); border: 1px solid rgba(248,81,73,0.35); }
  .sev { display: inline-block; padding: 2px 8px; border-radius: 4px; font-size: 0.75rem; font-weight: 700; }
  .sev-critical { background: rgba(248,81,73,0.22); color: #ff7b72; }
  .sev-high { background: rgba(219,109,40,0.22); color: #ffa657; }
  .sev-medium { background: rgba(210,153,34,0.22); color: #e3b341; }
  .sev-low { background: rgba(88,166,255,0.18); color: #79c0ff; }
  .muted { color: var(--muted); font-size: 0.85rem; }
  .match { margin-top: 4px; font-size: 0.82rem; }
  code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.84em; background: #192030; padding: 1px 5px; border-radius: 4px; }
</style>
</head>
<body>
<div class="wrap">
  <section class="card">
    <h1>mcpcheck Report &mdash; ${escapeHtml(report?.server || 'default')}</h1>
    <p class="muted">Generated offline by mcpcheck-cli v${escapeHtml(version)} &middot; Tools analyzed: ${report?.toolCount ?? 0} &middot; Total findings: ${summary.total}</p>
    <div class="grid">
      <div class="stat"><div class="label">Score &amp; Grade</div><div class="val">${report?.score ?? 100}/100 (${escapeHtml(report?.grade || 'A')})</div></div>
      <div class="stat"><div class="label">Claude Compat</div><div class="val">${compat.claude.passed}/${compat.claude.passed + compat.claude.failed}</div></div>
      <div class="stat"><div class="label">OpenAI Strict</div><div class="val">${compat.openaiStrict.passed}/${compat.openaiStrict.passed + compat.openaiStrict.failed}</div></div>
      <div class="stat"><div class="label">Gemini Compat</div><div class="val">${compat.gemini.passed}/${compat.gemini.passed + compat.gemini.failed}</div></div>
      <div class="stat"><div class="label">Context Token Tax</div><div class="val">${tax.totalTokens} tok</div></div>
    </div>
  </section>
  ${probeBanner}
  <section class="card">
    <h2>Context Token Tax (1,000 × 20-Turn Sessions)</h2>
    <div class="grid">
      <div class="stat"><div class="label">Opus ($15/1M)</div><div class="val">$${(tax.costPer1kSessionsUsd?.opus ?? 0).toFixed(2)}</div></div>
      <div class="stat"><div class="label">Sonnet ($3/1M)</div><div class="val">$${(tax.costPer1kSessionsUsd?.sonnet ?? 0).toFixed(2)}</div></div>
      <div class="stat"><div class="label">Flash ($0.15/1M)</div><div class="val">$${(tax.costPer1kSessionsUsd?.flash ?? 0).toFixed(2)}</div></div>
      <div class="stat"><div class="label">Heaviest Tool</div><div class="val">${escapeHtml(tax.heaviestTool || 'n/a')} (${tax.maxToolTokens})</div></div>
    </div>
  </section>
  <section class="card">
    <h2>Per-Tool Compatibility &amp; Token Bloat</h2>
    ${perTool.length > 0 ? `<table><thead><tr><th>Tool</th><th style="text-align:right">Tokens</th><th>Token Bar</th><th>Model Compatibility</th></tr></thead><tbody>${toolRows}</tbody></table>` : '<p class="muted">No tools in manifest.</p>'}
  </section>
  <section class="card">
    <h2>Findings (${findings.length})</h2>
    ${findings.length > 0 ? `<table><thead><tr><th>Severity</th><th>Rule</th><th>Tool</th><th>Issue</th><th>Remediation</th></tr></thead><tbody>${findingRows}</tbody></table>` : '<p class="muted">No issues detected.</p>'}
  </section>
</div>
</body>
</html>`;
}

/**
 * Formats a check/probe report as valid JUnit XML with strict XML escaping and secret redaction.
 * @param {object} report
 * @returns {string}
 */
export function formatCheckJunit(report) {
  const perTool = Array.isArray(report?.perTool) ? report.perTool : [];
  const findings = Array.isArray(report?.findings) ? report.findings : [];
  const serverName = report?.server || 'default';

  const findingsByTool = new Map();
  const manifestFindings = [];
  for (const f of findings) {
    if (f.tool === '*') {
      manifestFindings.push(f);
      continue;
    }
    if (!findingsByTool.has(f.tool)) findingsByTool.set(f.tool, []);
    findingsByTool.get(f.tool).push(f);
  }

  const testCases = [];
  let failures = 0;

  for (const t of perTool) {
    const toolFindings = findingsByTool.get(t.name) || [];
    if (toolFindings.length === 0) {
      testCases.push(
        `    <testcase classname="${escapeXml(serverName)}" name="${escapeXml(t.name)}" time="0.000" />`,
      );
    } else {
      failures += 1;
      const msg = toolFindings.map((f) => `[${String(f.severity || '').toUpperCase()}] ${f.id}: ${f.title}`).join('; ');
      const body = toolFindings
        .map((f) => `${f.id} (${f.severity}) ${f.title}: ${f.detail || ''}${f.match ? ` [match: ${f.match}]` : ''}`)
        .join('\n');
      testCases.push(
        `    <testcase classname="${escapeXml(serverName)}" name="${escapeXml(t.name)}" time="0.000">\n      <failure message="${escapeXml(msg)}" type="mcpcheck">${escapeXml(body)}</failure>\n    </testcase>`,
      );
    }
  }

  if (manifestFindings.length > 0 || testCases.length === 0) {
    if (manifestFindings.length > 0) {
      failures += 1;
      const msg = manifestFindings.map((f) => `[${String(f.severity || '').toUpperCase()}] ${f.id}: ${f.title}`).join('; ');
      const body = manifestFindings.map((f) => `${f.id} (${f.severity}) ${f.title}: ${f.detail || ''}`).join('\n');
      testCases.push(
        `    <testcase classname="${escapeXml(serverName)}" name="manifest.token-tax" time="0.000">\n      <failure message="${escapeXml(msg)}" type="mcpcheck">${escapeXml(body)}</failure>\n    </testcase>`,
      );
    } else {
      testCases.push(
        `    <testcase classname="${escapeXml(serverName)}" name="manifest.empty" time="0.000" />`,
      );
    }
  }

  return [
    '<?xml version="1.0" encoding="UTF-8"?>',
    `<testsuites>`,
    `  <testsuite name="mcpcheck:${escapeXml(serverName)}" tests="${testCases.length}" failures="${failures}" errors="0" skipped="0">`,
    ...testCases,
    '  </testsuite>',
    '</testsuites>',
  ].join('\n');
}
