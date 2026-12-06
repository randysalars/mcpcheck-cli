import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import {
  formatCheckHtml,
  formatCheckJunit,
  formatCheckMarkdown,
} from '../src/formatters.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..');
const WEB_DIR = path.join(REPO_ROOT, 'web');

function buildHostileReport() {
  const secretToken = ['sk', 'ant', 'api03', 'Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4'].join('-');
  return {
    secretToken,
    report: {
      server: `srv|pipe <script>alert(1)</script> " onclick="x" & 'q' ${secretToken}`,
      toolCount: 1,
      score: 45,
      grade: 'D',
      summary: { critical: 1, high: 1, medium: 0, low: 0, total: 2 },
      compatibilitySummary: {
        claude: { passed: 0, failed: 1 },
        openaiStrict: { passed: 0, failed: 1 },
        gemini: { passed: 0, failed: 1 },
      },
      tokenTax: {
        totalTokens: 120,
        avgTokensPerTool: 120,
        maxToolTokens: 120,
        heaviestTool: `tool|name<img src=x onerror=1> ${secretToken}`,
        costPer1kSessionsUsd: { opus: 36, sonnet: 7.2, flash: 0.36 },
      },
      perTool: [
        {
          name: `tool|xss<script>alert(1)</script>" onclick="x' & ${secretToken}`,
          tokens: 120,
          depth: 2,
          compatibility: { claude: false, openaiStrict: false, gemini: false },
          issues: ['MC-SEC-002'],
          descriptionPreview: 'preview',
        },
      ],
      findings: [
        {
          id: 'MC-SEC-002',
          severity: 'high',
          category: 'security',
          tool: `tool|xss<script>alert(1)</script>" onclick="x' & ${secretToken}`,
          path: 'tool.description',
          title: `Embedded <script>alert(1)</script> | " onclick="x" & 'single' ${secretToken}`,
          detail: `Line1\nLine2 with | pipe & <tags> and ${secretToken}`,
          match: secretToken,
          remediation: `Strip ${secretToken} & <tag> "quote" 'apostrophe'`,
        },
      ],
    },
  };
}

describe('report formatters and web parity', () => {
  test('formatCheckMarkdown escapes GFM pipes/HTML tags, collapses cell newlines, and redacts secrets', () => {
    const { report, secretToken } = buildHostileReport();
    const md = formatCheckMarkdown(report);

    assert.equal(md.includes(secretToken), false, 'raw secret must not appear in Markdown output');
    assert.ok(md.includes('[REDACTED:anthropic_key]'));
    assert.equal(md.includes('<script>'), false);
    assert.ok(md.includes('&lt;script&gt;alert(1)&lt;/script&gt;'));
    assert.ok(md.includes('\\|'));
    assert.equal(md.includes('Line1\nLine2'), false, 'newlines inside Markdown table cells must be collapsed');
    assert.ok(md.includes('Line1 Line2'));
  });

  test('formatCheckHtml generates offline HTML5 with CSP, zero scripts/external URLs, XSS escaping, and secret redaction', () => {
    const { report, secretToken } = buildHostileReport();
    const html = formatCheckHtml(report, { version: '0.1.0' });

    assert.match(html, /^<!DOCTYPE html>/);
    assert.ok(
      html.includes('<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'">'),
    );
    assert.equal(/<script\b/i.test(html), false, 'HTML report must contain zero <script> tags');
    assert.equal(/https?:\/\//i.test(html), false, 'HTML report must contain zero external http(s) links');

    assert.equal(html.includes('<script>alert(1)</script>'), false);
    assert.equal(html.includes('" onclick="x'), false);
    assert.ok(html.includes('&lt;script&gt;alert(1)&lt;/script&gt;'));
    assert.ok(html.includes('&quot; onclick=&quot;x'));

    assert.equal(html.includes(secretToken), false, 'raw secret must not appear in HTML output');
    assert.ok(html.includes('[REDACTED:anthropic_key]'));
  });

  test('formatCheckJunit emits valid XML escaping & < > " \' and redacting secrets', () => {
    const { report, secretToken } = buildHostileReport();
    const xml = formatCheckJunit(report);

    assert.match(xml, /^<\?xml version="1\.0" encoding="UTF-8"\?>/);
    assert.ok(xml.includes('<testsuites>'));
    assert.ok(xml.includes('<testsuite '));
    assert.ok(xml.includes('<testcase '));
    assert.ok(xml.includes('<failure '));
    assert.ok(xml.includes('</testsuite>'));
    assert.ok(xml.includes('</testsuites>'));

    assert.equal(xml.includes('<script>'), false);
    assert.ok(xml.includes('&amp;'));
    assert.ok(xml.includes('&lt;script&gt;'));
    assert.ok(xml.includes('&quot;'));
    assert.ok(xml.includes('&apos;'));

    assert.equal(xml.includes(secretToken), false, 'raw secret must not appear in JUnit XML');
    assert.ok(xml.includes('[REDACTED:anthropic_key]'));
  });

  test('web parity check enforces strict CSP, zero external assets/inline handlers, zero innerHTML/eval, and valid JS syntax', () => {
    assert.equal(fs.existsSync(WEB_DIR), true, 'web/ directory must exist');

    const headersPath = path.join(WEB_DIR, '_headers');
    const indexPath = path.join(WEB_DIR, 'index.html');
    const notFoundPath = path.join(WEB_DIR, '404.html');
    const appJsPath = path.join(WEB_DIR, 'app.js');

    const headers = fs.readFileSync(headersPath, 'utf8');
    assert.match(headers, /Content-Security-Policy:/);
    assert.match(headers, /connect-src 'none'/);
    assert.match(headers, /script-src 'self'/);
    assert.match(headers, /style-src 'self'/);
    assert.match(headers, /frame-ancestors 'none'/);
    assert.match(headers, /form-action 'none'/);

    for (const htmlFile of [indexPath, notFoundPath]) {
      const html = fs.readFileSync(htmlFile, 'utf8');
      // Zero inline event handlers like onclick= / onload= / onerror=
      assert.equal(/\son[a-z]+\s*=/i.test(html), false, `${path.basename(htmlFile)} must have zero inline event handlers`);

      // Zero external asset tags (<script>, <link>, <img>, <iframe>, <source>, <video>, <audio> pointing to http(s)://)
      const assetTags = html.match(/<(?:script|link|img|iframe|source|video|audio)\b[^>]*>/gi) || [];
      for (const tag of assetTags) {
        assert.equal(
          /\b(?:src|href)\s*=\s*["']?https?:\/\//i.test(tag),
          false,
          `${path.basename(htmlFile)} must not load external asset: ${tag}`,
        );
      }

      // Zero inline script bodies
      const scriptMatches = [...html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)];
      for (const [, attrs, body] of scriptMatches) {
        assert.match(attrs, /\bsrc=["']\/app\.js["']/);
        assert.equal(body.trim(), '', `${path.basename(htmlFile)} must not contain inline script code`);
      }
    }

    const appJs = fs.readFileSync(appJsPath, 'utf8');
    assert.equal(/\.innerHTML\b/.test(appJs), false, 'web/app.js must not use innerHTML');
    assert.equal(/\.outerHTML\b/.test(appJs), false, 'web/app.js must not use outerHTML');
    assert.equal(/\.insertAdjacentHTML\b/.test(appJs), false, 'web/app.js must not use insertAdjacentHTML');
    assert.equal(/\bdocument\.write\b/.test(appJs), false, 'web/app.js must not use document.write');
    assert.equal(/\beval\s*\(/.test(appJs), false, 'web/app.js must not use eval(');
    assert.equal(/\bnew\s+Function\b/.test(appJs), false, 'web/app.js must not use new Function');

    const syntaxCheck = spawnSync(process.execPath, ['--check', appJsPath], { encoding: 'utf8' });
    assert.equal(syntaxCheck.status, 0, `node --check web/app.js failed: ${syntaxCheck.stderr}`);
  });
});
