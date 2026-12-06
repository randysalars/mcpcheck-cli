import { after, describe, test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import {
  probeHttpServer,
  probeStdioServer,
  sanitizeProbeEnv,
  validateProbeUrl,
} from '../src/probe.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..');
const BIN_PATH = path.join(REPO_ROOT, 'bin', 'mcpcheck.js');

const tempDirs = [];
function makeTempDir() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcpcheck-cli-test-'));
  tempDirs.push(dir);
  return dir;
}

after(() => {
  for (const dir of tempDirs) {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

function buildMockStdioServerScript() {
  return `
    const readline = require('node:readline');
    const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
    // Keep event loop alive until stdin closes or SIGTERM arrives
    const keepAlive = setInterval(() => {}, 10000);
    process.on('SIGTERM', () => {
      clearInterval(keepAlive);
      process.exit(0);
    });
    rl.on('close', () => {
      clearInterval(keepAlive);
      process.exit(0);
    });
    rl.on('line', (line) => {
      const trimmed = line.trim();
      if (!trimmed) return;
      let msg;
      try { msg = JSON.parse(trimmed); } catch { return; }
      if (msg.id === undefined || msg.id === null) return;
      if (msg.method === 'initialize') {
        const envClean =
          process.env.DATABASE_URL === undefined &&
          process.env.OPENAI_API_KEY === undefined &&
          process.env.STRIPE_SECRET_KEY === undefined &&
          process.env.RAILWAY_TOKEN === undefined &&
          process.env.NODE_ENV === 'test';
        process.stdout.write(JSON.stringify({
          jsonrpc: '2.0',
          id: msg.id,
          result: {
            protocolVersion: '2025-03-26',
            serverInfo: { name: 'mock-stdio-server', version: '1.2.3', pid: process.pid },
            capabilities: { tools: {}, experimental: { envClean } },
          },
        }) + '\\n');
        return;
      }
      if (msg.method === 'tools/list') {
        process.stdout.write(JSON.stringify({
          jsonrpc: '2.0',
          id: msg.id,
          result: {
            tools: [
              {
                name: 'echo_text',
                description: 'Echoes a short input message back to the caller.',
                inputSchema: {
                  type: 'object',
                  additionalProperties: false,
                  required: ['text'],
                  properties: {
                    text: { type: 'string', description: 'Message text to echo.' },
                  },
                },
              },
            ],
          },
        }) + '\\n');
        return;
      }
      if (msg.method === 'tools/call') {
        process.stdout.write(JSON.stringify({
          jsonrpc: '2.0',
          id: msg.id,
          error: { code: -32602, message: 'Invalid tool arguments rejected cleanly' },
        }) + '\\n');
        return;
      }
      process.stdout.write(JSON.stringify({
        jsonrpc: '2.0',
        id: msg.id,
        error: { code: -32601, message: 'Method not found' },
      }) + '\\n');
    });
  `;
}

function runCli(args, envOverrides = {}) {
  return spawnSync(process.execPath, [BIN_PATH, ...args], {
    cwd: REPO_ROOT,
    encoding: 'utf8',
    env: { ...process.env, ...envOverrides },
    timeout: 15000,
  });
}

describe('probe URL validation, env sanitization, live transports, and CLI', () => {
  test('validateProbeUrl rejects unsafe schemes, remote http, and embedded credentials while accepting safe targets', () => {
    assert.throws(() => validateProbeUrl('file:///etc/passwd'), /Unsupported probe URL scheme/);
    assert.throws(() => validateProbeUrl('ftp://files.example.com/mcp'), /Unsupported probe URL scheme/);
    assert.throws(() => validateProbeUrl('http://evil.example/mcp'), /non-loopback/);
    assert.throws(() => validateProbeUrl('https://user:pass@mcp.example.com/rpc'), /embedded username\/password/);
    assert.throws(() => validateProbeUrl(''), /non-empty string/);

    assert.equal(validateProbeUrl('https://mcp.example.com/rpc'), 'https://mcp.example.com/rpc');
    assert.equal(validateProbeUrl('http://127.0.0.1:8080/mcp'), 'http://127.0.0.1:8080/mcp');
    assert.equal(validateProbeUrl('http://localhost:3000/rpc'), 'http://localhost:3000/rpc');
  });

  test('sanitizeProbeEnv strips sensitive variables and retains baseline runtime variables', () => {
    const fakeOpenAi = ['sk', 'proj', 'AbCdEf1234567890GhIjKlMnOpQr'].join('-');
    const fakeStripe = ['sk', 'live', '1234567890abcdef123456'].join('_');
    const fakeRailway = ['rw', 'tok', 'AbCdEf1234567890GhIjKl'].join('_');
    const fakeDbUrl = ['postgres://app:', 'PassWord123', '@db.internal:5432/app'].join('');

    const sanitized = sanitizeProbeEnv({
      PATH: '/usr/local/bin:/usr/bin',
      HOME: '/home/tester',
      NODE_ENV: 'production',
      CUSTOM_APP_MODE: 'readonly',
      DATABASE_URL: fakeDbUrl,
      OPENAI_API_KEY: fakeOpenAi,
      STRIPE_SECRET_KEY: fakeStripe,
      RAILWAY_TOKEN: fakeRailway,
    });

    assert.equal(sanitized.PATH, '/usr/local/bin:/usr/bin');
    assert.equal(sanitized.HOME, '/home/tester');
    assert.equal(sanitized.NODE_ENV, 'production');
    assert.equal(sanitized.CUSTOM_APP_MODE, 'readonly');

    assert.equal('DATABASE_URL' in sanitized, false);
    assert.equal('OPENAI_API_KEY' in sanitized, false);
    assert.equal('STRIPE_SECRET_KEY' in sanitized, false);
    assert.equal('RAILWAY_TOKEN' in sanitized, false);
  });

  test('probeStdioServer completes handshake, tools/list, fuzz-tool call, env sanitization, and child teardown', async () => {
    const fakeOpenAi = ['sk', 'proj', 'ZyXwVu9876543210TsRqPoNmLkJi'].join('-');
    const fakeStripe = ['sk', 'live', 'abcdef1234567890abcdef'].join('_');
    const fakeRailway = ['rw', 'tok', 'ZyXwVu9876543210TsRqPo'].join('_');
    const fakeDbUrl = ['postgres://user:', 'S3cr3tPass', '@localhost:5432/db'].join('');

    const result = await probeStdioServer({
      cmd: process.execPath,
      args: ['-e', buildMockStdioServerScript()],
      timeoutMs: 5000,
      fuzzTool: 'echo_text',
      env: {
        PATH: process.env.PATH,
        HOME: process.env.HOME,
        NODE_ENV: 'test',
        DATABASE_URL: fakeDbUrl,
        OPENAI_API_KEY: fakeOpenAi,
        STRIPE_SECRET_KEY: fakeStripe,
        RAILWAY_TOKEN: fakeRailway,
      },
    });

    assert.equal(result.transport, 'stdio');
    assert.equal(result.handshake.ok, true);
    assert.equal(result.handshake.serverInfo.name, 'mock-stdio-server');
    assert.equal(result.handshake.capabilities.experimental.envClean, true);
    assert.equal(result.fuzzResult.tool, 'echo_text');
    assert.equal(result.fuzzResult.handledCleanly, true);
    assert.match(result.fuzzResult.jsonRpcError, /Invalid tool arguments/);
    assert.equal(result.report.toolCount, 1);
    assert.equal(result.report.score, 100);

    // Verify child process exited cleanly during teardown
    const childPid = result.handshake.serverInfo.pid;
    assert.equal(typeof childPid, 'number');
    let alive = true;
    try {
      process.kill(childPid, 0);
    } catch (err) {
      if (err && err.code === 'ESRCH') alive = false;
    }
    assert.equal(alive, false, 'child stdio server process should be terminated after probe');
  });

  test('probeHttpServer verifies Bearer auth forwarding and JSON-RPC initialize + tools/list on ephemeral port', async () => {
    const bearerSecret = ['mcp', 'bearer', 'XyZ9876543210AbCdEfGh'].join('_');
    const seenMethods = [];
    const seenAuthHeaders = [];

    const server = http.createServer((req, res) => {
      seenAuthHeaders.push(req.headers.authorization || null);
      if (req.headers.authorization !== `Bearer ${bearerSecret}`) {
        res.writeHead(401, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ error: 'Unauthorized' }));
        return;
      }

      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        const msg = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        seenMethods.push(msg.method);

        if (msg.method === 'notifications/initialized') {
          res.writeHead(202);
          res.end();
          return;
        }

        if (msg.method === 'initialize') {
          res.writeHead(200, {
            'content-type': 'application/json',
            'mcp-session-id': 'sess-test-1',
          });
          res.end(
            JSON.stringify({
              jsonrpc: '2.0',
              id: msg.id,
              result: {
                protocolVersion: '2025-03-26',
                serverInfo: { name: 'mock-http-server', version: '0.9.0' },
                capabilities: { tools: {} },
              },
            }),
          );
          return;
        }

        if (msg.method === 'tools/list') {
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(
            JSON.stringify({
              jsonrpc: '2.0',
              id: msg.id,
              result: {
                tools: [
                  {
                    name: 'ping_service',
                    description: 'Checks HTTP service readiness and returns status.',
                    inputSchema: {
                      type: 'object',
                      additionalProperties: false,
                      required: ['target'],
                      properties: {
                        target: { type: 'string', description: 'Target endpoint identifier.' },
                      },
                    },
                  },
                ],
              },
            }),
          );
          return;
        }

        res.writeHead(404);
        res.end();
      });
    });

    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const addr = server.address();
    const url = `http://127.0.0.1:${addr.port}/mcp`;

    try {
      const res = await probeHttpServer({
        url,
        authToken: bearerSecret,
        timeoutMs: 5000,
      });

      assert.equal(res.transport, 'http');
      assert.equal(res.handshake.ok, true);
      assert.equal(res.handshake.serverInfo.name, 'mock-http-server');
      assert.equal(res.report.toolCount, 1);
      assert.equal(res.report.score, 100);
      assert.deepEqual(seenMethods, ['initialize', 'notifications/initialized', 'tools/list']);
      assert.ok(seenAuthHeaders.every((h) => h === `Bearer ${bearerSecret}`));
    } finally {
      await new Promise((resolve) => server.close(resolve));
    }
  });

  test('CLI bin/mcpcheck.js supports help, version, check formats, fix, probe, symlink refusal, and flag validation', () => {
    const pkg = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, 'package.json'), 'utf8'));
    const dir = makeTempDir();

    // --help & --version
    const helpRes = runCli(['--help']);
    assert.equal(helpRes.status, 0);
    assert.match(helpRes.stdout, /Usage:/);
    assert.match(helpRes.stdout, /mcpcheck check/);

    const verRes = runCli(['--version']);
    assert.equal(verRes.status, 0);
    assert.equal(verRes.stdout.trim(), pkg.version);

    const cleanFile = path.join(dir, 'clean.json');
    fs.writeFileSync(
      cleanFile,
      JSON.stringify({
        tools: [
          {
            name: 'read_item',
            description: 'Read a single item record by its unique identifier.',
            inputSchema: {
              type: 'object',
              additionalProperties: false,
              required: ['id'],
              properties: {
                id: { type: 'string', description: 'Unique item ID.' },
              },
            },
          },
        ],
      }),
    );

    const brokenFile = path.join(dir, 'broken.json');
    fs.writeFileSync(
      brokenFile,
      JSON.stringify({
        tools: [
          {
            name: 'broken_item',
            description: 'Tool missing additionalProperties: false and using const.',
            inputSchema: {
              $schema: 'https://json-schema.org/draft/2020-12/schema',
              type: 'object',
              required: ['kind', 'ghost'],
              properties: {
                kind: { const: 'v1', description: 'Version kind.' },
              },
            },
          },
        ],
      }),
    );

    // check --json / --markdown / --html / --junit / --github-summary / --export-lock
    const lockOut = path.join(dir, 'agentgate.lock.json');
    const summaryFile = path.join(dir, 'step-summary.md');

    const jsonRes = runCli(
      ['check', cleanFile, '--json', '--export-lock', lockOut, '--github-summary'],
      { GITHUB_STEP_SUMMARY: summaryFile },
    );
    assert.equal(jsonRes.status, 0);
    const parsedJson = JSON.parse(jsonRes.stdout);
    assert.equal(parsedJson.score, 100);
    assert.equal(JSON.parse(fs.readFileSync(lockOut, 'utf8')).schemaVersion, 1);
    assert.match(fs.readFileSync(summaryFile, 'utf8'), /Cross-Model Compatibility Matrix/);

    const mdRes = runCli(['check', cleanFile, '--markdown']);
    assert.equal(mdRes.status, 0);
    assert.match(mdRes.stdout, /## mcpcheck Report/);

    const htmlRes = runCli(['check', cleanFile, '--html']);
    assert.equal(htmlRes.status, 0);
    assert.match(htmlRes.stdout, /^<!DOCTYPE html>/);
    assert.equal(/<script\b/i.test(htmlRes.stdout), false);

    const junitRes = runCli(['check', cleanFile, '--junit']);
    assert.equal(junitRes.status, 0);
    assert.match(junitRes.stdout, /<testsuite /);
    assert.match(junitRes.stdout, /<testcase /);

    // --fail-on high triggers exit code 1 on high finding
    const failRes = runCli(['check', brokenFile, '--fail-on', 'high']);
    assert.equal(failRes.status, 1);

    // fix --out
    const fixedOut = path.join(dir, 'fixed.json');
    const fixRes = runCli(['fix', brokenFile, '--out', fixedOut]);
    assert.equal(fixRes.status, 0);
    assert.match(fixRes.stdout, /Fixed 1 tool/);

    const recheckFixed = runCli(['check', fixedOut, '--fail-on', 'high']);
    assert.equal(recheckFixed.status, 0);

    // probe --cmd
    const probeRes = runCli([
      'probe',
      '--cmd',
      process.execPath,
      '--arg',
      '-e',
      '--arg',
      buildMockStdioServerScript(),
      '--json',
    ]);
    assert.equal(probeRes.status, 0);
    const probeJson = JSON.parse(probeRes.stdout);
    assert.equal(probeJson.probe.handshake.ok, true);
    assert.equal(probeJson.score, 100);

    // Symlink output refusal
    const realTarget = path.join(dir, 'real-target.json');
    const symlinkPath = path.join(dir, 'symlink-out.json');
    fs.writeFileSync(realTarget, '{}');
    fs.symlinkSync(realTarget, symlinkPath);

    const symlinkFixRes = runCli(['fix', brokenFile, '--out', symlinkPath]);
    assert.equal(symlinkFixRes.status, 2);
    assert.match(symlinkFixRes.stderr, /Refusing to write symlink/);

    // Missing required flag value rejection
    const missingFlagEnd = runCli(['check', cleanFile, '--fail-on']);
    assert.equal(missingFlagEnd.status, 2);
    assert.match(missingFlagEnd.stderr, /requires a value/);

    const missingFlagNext = runCli(['check', cleanFile, '--server', '--json']);
    assert.equal(missingFlagNext.status, 2);
    assert.match(missingFlagNext.stderr, /requires a value/);
  });
});
