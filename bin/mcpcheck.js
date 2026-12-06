#!/usr/bin/env node
/**
 * mcpcheck-cli entry point.
 * Pure Node.js ESM, zero external dependencies.
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  formatCheckHtml,
  formatCheckJson,
  formatCheckJunit,
  formatCheckMarkdown,
  formatCheckText,
} from '../src/formatters.js';
import { probeHttpServer, probeStdioServer } from '../src/probe.js';
import {
  checkManifest,
  fixManifest,
  redactDeep,
  redactSecrets,
  SEVERITY_RANK,
} from '../src/schema-check.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const MAX_INPUT_BYTES = 10 * 1024 * 1024;
const MAX_OUTPUT_BYTES = 5 * 1024 * 1024;
const MAX_GITHUB_SUMMARY_BYTES = 1024 * 1024;

const VALID_FAIL_LEVELS = new Set(['critical', 'high', 'medium', 'low', 'none']);

const BOOLEAN_FLAGS = new Set([
  'help',
  'version',
  'json',
  'markdown',
  'html',
  'junit',
  'github-summary',
]);

const VALUE_FLAGS = new Set([
  'fail-on',
  'server',
  'out',
  'export-lock',
  'cmd',
  'arg',
  'timeout',
  'fuzz-tool',
  'url',
  'auth-token-env',
]);

function getVersion() {
  try {
    const pkgPath = path.resolve(__dirname, '..', 'package.json');
    const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));
    return pkg.version || '0.1.0';
  } catch {
    return '0.1.0';
  }
}

function printHelp() {
  const version = getVersion();
  console.log(`mcpcheck v${version} - Cross-model MCP schema checker, token-tax analyzer, fixer, and live prober

Usage:
  mcpcheck check <tools.json> [--server <name>] [--json] [--markdown] [--html] [--junit] [--github-summary] [--export-lock <file>] [--fail-on critical|high|medium|low|none]
  mcpcheck fix <tools.json> [--out <fixed.json>] [--json]
  mcpcheck probe --cmd <cmd> [--arg <arg>...] [--timeout <ms>] [--server <name>] [--fuzz-tool <name>] [--json] [--markdown] [--html] [--junit] [--github-summary] [--export-lock <file>] [--fail-on critical|high|medium|low|none]
  mcpcheck probe --url <https://...> [--auth-token-env <VAR>] [--timeout <ms>] [--server <name>] [--fuzz-tool <name>] [--json] [--markdown] [--html] [--junit] [--github-summary] [--export-lock <file>] [--fail-on critical|high|medium|low|none]
  mcpcheck --help | --version`);
}

function parseArgs(argv) {
  const dashDashIdx = argv.indexOf('--');
  const beforeDash = dashDashIdx === -1 ? argv : argv.slice(0, dashDashIdx);
  const afterDash = dashDashIdx === -1 ? [] : argv.slice(dashDashIdx + 1);

  const flags = {};
  const multiFlags = {};
  const positionals = [];

  for (let i = 0; i < beforeDash.length; i++) {
    const arg = beforeDash[i];
    if (arg === '-h') {
      flags.help = true;
      continue;
    }
    if (arg === '-v') {
      flags.version = true;
      continue;
    }
    if (arg.startsWith('--')) {
      const eqIdx = arg.indexOf('=');
      if (eqIdx !== -1) {
        const key = arg.slice(2, eqIdx);
        const val = arg.slice(eqIdx + 1);
        if (!BOOLEAN_FLAGS.has(key) && !VALUE_FLAGS.has(key)) {
          throw new Error(`Unknown flag: --${key}`);
        }
        if (BOOLEAN_FLAGS.has(key)) {
          throw new Error(`Boolean flag --${key} does not accept a value`);
        }
        flags[key] = val;
        if (!multiFlags[key]) multiFlags[key] = [];
        multiFlags[key].push(val);
      } else {
        const key = arg.slice(2);
        if (!BOOLEAN_FLAGS.has(key) && !VALUE_FLAGS.has(key)) {
          throw new Error(`Unknown flag: --${key}`);
        }
        if (VALUE_FLAGS.has(key)) {
          const next = beforeDash[i + 1];
          if (next === undefined || next.startsWith('--')) {
            throw new Error(`Flag --${key} requires a value`);
          }
          flags[key] = next;
          if (!multiFlags[key]) multiFlags[key] = [];
          multiFlags[key].push(next);
          i += 1;
        } else {
          flags[key] = true;
        }
      }
    } else {
      positionals.push(arg);
    }
  }

  return { flags, multiFlags, positionals, afterDash };
}

function readSafeFile(filePath, maxBytes = MAX_INPUT_BYTES) {
  const resolved = path.resolve(filePath);
  let stat;
  try {
    stat = fs.lstatSync(resolved);
  } catch (err) {
    if (err && err.code === 'ENOENT') {
      throw new Error(`Input file not found: ${resolved}`);
    }
    throw err;
  }

  if (stat.isSymbolicLink()) {
    throw new Error(`Refusing to read symlink: ${resolved}`);
  }
  if (!stat.isFile()) {
    throw new Error(`Input path is not a regular file: ${resolved}`);
  }
  if (stat.size > maxBytes) {
    throw new Error(`Input file exceeds ${maxBytes} byte limit (${stat.size} bytes): ${resolved}`);
  }

  const noFollow = fs.constants.O_NOFOLLOW || 0;
  const fd = fs.openSync(resolved, fs.constants.O_RDONLY | noFollow);
  try {
    const fstat = fs.fstatSync(fd);
    if (!fstat.isFile()) {
      throw new Error(`Input path is not a regular file: ${resolved}`);
    }
    if (fstat.size > maxBytes) {
      throw new Error(`Input file exceeds ${maxBytes} byte limit (${fstat.size} bytes): ${resolved}`);
    }
    const buf = Buffer.allocUnsafe(fstat.size);
    let offset = 0;
    while (offset < fstat.size) {
      const bytesRead = fs.readSync(fd, buf, offset, fstat.size - offset, offset);
      if (bytesRead === 0) break;
      offset += bytesRead;
    }
    return buf.subarray(0, offset).toString('utf8');
  } finally {
    fs.closeSync(fd);
  }
}

function writeSafeFile(filePath, content, maxBytes = MAX_OUTPUT_BYTES, { append = false } = {}) {
  const resolved = path.resolve(filePath);
  const payloadBuf = Buffer.from(content, 'utf8');

  if (payloadBuf.length > maxBytes) {
    throw new Error(`Output content exceeds ${maxBytes} byte limit (${payloadBuf.length} bytes): ${resolved}`);
  }

  let existingStat = null;
  try {
    existingStat = fs.lstatSync(resolved);
  } catch (err) {
    if (!err || err.code !== 'ENOENT') throw err;
  }

  if (existingStat) {
    if (existingStat.isSymbolicLink()) {
      throw new Error(`Refusing to write symlink: ${resolved}`);
    }
    if (!existingStat.isFile()) {
      throw new Error(`Output path is not a regular file: ${resolved}`);
    }
    if (append && existingStat.size + payloadBuf.length > maxBytes) {
      throw new Error(
        `Appending would exceed ${maxBytes} byte limit (${existingStat.size + payloadBuf.length} bytes): ${resolved}`,
      );
    }
  }

  fs.mkdirSync(path.dirname(resolved), { recursive: true });
  const noFollow = fs.constants.O_NOFOLLOW || 0;
  const openFlags =
    fs.constants.O_WRONLY |
    fs.constants.O_CREAT |
    (append ? fs.constants.O_APPEND : fs.constants.O_TRUNC) |
    noFollow;

  const fd = fs.openSync(resolved, openFlags, 0o644);
  try {
    let written = 0;
    while (written < payloadBuf.length) {
      written += fs.writeSync(fd, payloadBuf, written, payloadBuf.length - written);
    }
  } finally {
    fs.closeSync(fd);
  }
}

function resolveFailOn(flags) {
  const failOn = typeof flags['fail-on'] === 'string' ? flags['fail-on'].toLowerCase() : 'high';
  if (!VALID_FAIL_LEVELS.has(failOn)) {
    throw new Error(`Invalid --fail-on level "${failOn}". Expected critical|high|medium|low|none.`);
  }
  return failOn;
}

function emitReportOutputs(report, flags, probeMeta = null) {
  const failOn = resolveFailOn(flags);
  const version = getVersion();

  let rendered;
  if (flags.json) {
    rendered = formatCheckJson(report, probeMeta);
  } else if (flags.markdown) {
    rendered = formatCheckMarkdown(report, probeMeta);
  } else if (flags.html) {
    rendered = formatCheckHtml(report, { version, probeMeta });
  } else if (flags.junit) {
    rendered = formatCheckJunit(report);
  } else {
    rendered = formatCheckText(report, probeMeta);
  }

  if (Buffer.byteLength(rendered, 'utf8') > MAX_OUTPUT_BYTES) {
    throw new Error(`Formatted output exceeds ${MAX_OUTPUT_BYTES} byte limit`);
  }
  console.log(rendered);

  if (typeof flags['export-lock'] === 'string') {
    const lockJson = `${JSON.stringify(report.lockfile, null, 2)}\n`;
    writeSafeFile(flags['export-lock'], lockJson, MAX_OUTPUT_BYTES);
  }

  if (flags['github-summary'] && process.env.GITHUB_STEP_SUMMARY && process.env.GITHUB_STEP_SUMMARY.trim().length > 0) {
    const summaryPath = process.env.GITHUB_STEP_SUMMARY.trim();
    const md = `${formatCheckMarkdown(report, probeMeta)}\n`;
    writeSafeFile(summaryPath, md, MAX_GITHUB_SUMMARY_BYTES, { append: true });
  }

  if (failOn !== 'none') {
    const threshold = SEVERITY_RANK[failOn];
    const breached = Array.isArray(report.findings) &&
      report.findings.some((f) => (SEVERITY_RANK[f.severity] || 0) >= threshold);
    if (breached) {
      process.exitCode = 1;
    }
  }
}

function handleCheck(positionals, flags) {
  const inputPath = positionals[1];
  if (!inputPath) {
    throw new Error('check requires a <tools.json> file path');
  }
  const rawText = readSafeFile(inputPath, MAX_INPUT_BYTES);
  const parsed = JSON.parse(rawText);
  const server = typeof flags.server === 'string' ? flags.server : path.basename(inputPath);
  const report = checkManifest(parsed, { server });
  emitReportOutputs(report, flags, null);
}

function handleFix(positionals, flags) {
  const inputPath = positionals[1];
  if (!inputPath) {
    throw new Error('fix requires a <tools.json> file path');
  }
  const rawText = readSafeFile(inputPath, MAX_INPUT_BYTES);
  const parsed = JSON.parse(rawText);
  const { fixedTools, changes } = fixManifest(parsed);
  const safeFixed = redactDeep(fixedTools);
  const safeChanges = redactDeep(changes);
  const fixedPayload = `${JSON.stringify({ tools: safeFixed }, null, 2)}\n`;

  if (typeof flags.out === 'string') {
    writeSafeFile(flags.out, fixedPayload, MAX_OUTPUT_BYTES);
  }

  if (flags.json) {
    console.log(JSON.stringify({ fixedTools: safeFixed, changes: safeChanges }, null, 2));
    return;
  }

  if (typeof flags.out === 'string') {
    console.log(`Fixed ${safeFixed.length} tool(s) (${safeChanges.length} change(s)) -> ${path.resolve(flags.out)}`);
    for (const ch of safeChanges) {
      console.log(`  - [${ch.tool}] ${ch.action}: ${ch.detail}`);
    }
  } else {
    process.stdout.write(fixedPayload);
  }
}

async function handleProbe(flags, multiFlags, afterDash) {
  const hasCmd = typeof flags.cmd === 'string' && flags.cmd.trim().length > 0;
  const hasUrl = typeof flags.url === 'string' && flags.url.trim().length > 0;

  if (hasCmd && hasUrl) {
    throw new Error('probe accepts either --cmd or --url, not both');
  }
  if (!hasCmd && !hasUrl) {
    throw new Error('probe requires either --cmd <cmd> or --url <https://...>');
  }

  let timeoutMs = 10000;
  if (typeof flags.timeout === 'string') {
    const parsedTimeout = Number(flags.timeout);
    if (!Number.isFinite(parsedTimeout) || parsedTimeout <= 0) {
      throw new Error(`Invalid --timeout value "${flags.timeout}". Expected positive milliseconds.`);
    }
    timeoutMs = parsedTimeout;
  }

  const serverName = typeof flags.server === 'string' ? flags.server : null;
  const fuzzTool = typeof flags['fuzz-tool'] === 'string' ? flags['fuzz-tool'] : null;

  let probeResult;
  if (hasCmd) {
    const argList = [
      ...(Array.isArray(multiFlags.arg) ? multiFlags.arg : []),
      ...afterDash,
    ];
    probeResult = await probeStdioServer({
      cmd: flags.cmd,
      args: argList,
      timeoutMs,
      serverName,
      fuzzTool,
    });
  } else {
    let authToken = null;
    if (typeof flags['auth-token-env'] === 'string') {
      const envName = flags['auth-token-env'].trim();
      authToken = process.env[envName] || null;
      if (!authToken) {
        throw new Error(`Environment variable "${envName}" specified by --auth-token-env is unset or empty`);
      }
    }
    probeResult = await probeHttpServer({
      url: flags.url,
      authToken,
      timeoutMs,
      serverName,
      fuzzTool,
    });
  }

  const probeMeta = {
    transport: probeResult.transport,
    handshake: probeResult.handshake,
    fuzzResult: probeResult.fuzzResult,
  };
  emitReportOutputs(probeResult.report, flags, probeMeta);
}

async function main() {
  const { flags, multiFlags, positionals, afterDash } = parseArgs(process.argv.slice(2));

  if (flags.version) {
    console.log(getVersion());
    return;
  }
  if (flags.help || positionals.length === 0) {
    printHelp();
    return;
  }

  const cmd = positionals[0];
  switch (cmd) {
    case 'check':
      handleCheck(positionals, flags);
      break;
    case 'fix':
      handleFix(positionals, flags);
      break;
    case 'probe':
      await handleProbe(flags, multiFlags, afterDash);
      break;
    default:
      throw new Error(`Unknown command "${cmd}". Run "mcpcheck --help" for usage.`);
  }
}

main().catch((err) => {
  const msg = redactSecrets(err?.message || String(err));
  console.error(`Error: ${msg}`);
  process.exitCode = 2;
});
