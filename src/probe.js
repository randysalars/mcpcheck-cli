/**
 * Live MCP Server Protocol Prober (stdio & HTTP JSON-RPC 2.0).
 * Pure Node.js ESM, zero external dependencies.
 */

import { spawn } from 'node:child_process';
import { checkManifest, redactSecrets } from './schema-check.js';

const MAX_RESPONSE_BYTES = 10 * 1024 * 1024;
const MAX_STDERR_BYTES = 64 * 1024;
const PROTOCOL_VERSION = '2025-03-26';

const SAFE_KEEP_ENV_VARS = new Set([
  'PATH',
  'HOME',
  'USER',
  'SHELL',
  'TERM',
  'NODE_ENV',
  'TMPDIR',
]);

const SENSITIVE_ENV_RE =
  /(?:KEY|SECRET|TOKEN|PASSWORD|PASS|CREDENTIAL|AUTH|PRIVATE|DATABASE_URL|RAILWAY|STRIPE|AWS_|OPENAI_|ANTHROPIC_|GEMINI_|GOOGLE_API|GITHUB_)/i;

/**
 * Validates that a probe URL uses https:// or loopback http:// (127.0.0.1 / localhost / [::1])
 * and contains no embedded credentials.
 * @param {string} urlStr
 * @returns {string}
 */
export function validateProbeUrl(urlStr) {
  if (typeof urlStr !== 'string' || urlStr.trim().length === 0) {
    throw new Error('Probe URL must be a non-empty string');
  }

  let parsed;
  try {
    parsed = new URL(urlStr.trim());
  } catch {
    throw new Error(`Invalid probe URL: ${redactSecrets(urlStr)}`);
  }

  if (parsed.username || parsed.password) {
    throw new Error('Probe URL must not contain embedded username/password credentials');
  }

  if (parsed.protocol === 'https:') {
    return parsed.href;
  }

  if (parsed.protocol === 'http:') {
    const host = parsed.hostname.toLowerCase();
    if (host === '127.0.0.1' || host === 'localhost' || host === '[::1]' || host === '::1') {
      return parsed.href;
    }
    throw new Error(`Insecure http:// probe URL rejected for non-loopback host "${host}". Use https://.`);
  }

  throw new Error(`Unsupported probe URL scheme "${parsed.protocol}". Only https:// or loopback http:// is allowed.`);
}

/**
 * Strips sensitive secret/credential environment variables while keeping baseline runtime vars.
 * @param {Record<string, string|undefined>} [envObj]
 * @returns {Record<string, string>}
 */
export function sanitizeProbeEnv(envObj = process.env) {
  const clean = {};
  if (!envObj || typeof envObj !== 'object') return clean;

  for (const [k, v] of Object.entries(envObj)) {
    if (typeof v !== 'string') continue;
    if (SAFE_KEEP_ENV_VARS.has(k)) {
      clean[k] = v;
      continue;
    }
    if (SENSITIVE_ENV_RE.test(k)) {
      continue;
    }
    clean[k] = v;
  }

  return clean;
}

function validateInitializeResult(initResult) {
  if (!initResult || typeof initResult !== 'object' || Array.isArray(initResult)) {
    throw new Error('Invalid MCP initialize response: expected result object');
  }
  if (!initResult.serverInfo || typeof initResult.serverInfo !== 'object' || Array.isArray(initResult.serverInfo)) {
    throw new Error('Invalid MCP initialize response: missing serverInfo object');
  }
  if (!initResult.capabilities || typeof initResult.capabilities !== 'object' || Array.isArray(initResult.capabilities)) {
    throw new Error('Invalid MCP initialize response: missing capabilities object');
  }
}

async function cleanupChildProcess(child) {
  if (!child) return;
  try {
    if (child.stdin && !child.stdin.destroyed) {
      child.stdin.end();
    }
  } catch {
    // Ignore stream close errors during teardown.
  }

  if (child.exitCode !== null || child.signalCode !== null) {
    return;
  }

  try {
    child.kill('SIGTERM');
  } catch {
    return;
  }

  await new Promise((resolve) => {
    let settled = false;
    const done = () => {
      if (settled) return;
      settled = true;
      resolve();
    };

    const killTimer = setTimeout(() => {
      if (child.exitCode === null && child.signalCode === null) {
        try {
          child.kill('SIGKILL');
        } catch {
          // Ignore kill errors if already exited.
        }
      }
      done();
    }, 300);
    if (typeof killTimer.unref === 'function') killTimer.unref();

    child.once('exit', () => {
      clearTimeout(killTimer);
      done();
    });
  });
}

/**
 * Probes a live stdio MCP server via JSON-RPC 2.0 handshake and tools/list.
 * @param {object} options
 * @returns {Promise<object>}
 */
export async function probeStdioServer({
  cmd,
  args = [],
  timeoutMs = 10000,
  serverName = null,
  fuzzTool = null,
  env = process.env,
}) {
  if (typeof cmd !== 'string' || cmd.trim().length === 0) {
    throw new Error('probeStdioServer requires a non-empty "cmd"');
  }
  if (!Array.isArray(args) || args.some((a) => typeof a !== 'string')) {
    throw new Error('probeStdioServer "args" must be an array of strings');
  }
  const effectiveTimeout = Number.isFinite(timeoutMs) && timeoutMs > 0 ? timeoutMs : 10000;

  let child = null;
  let stderrText = '';
  let stdoutBytes = 0;
  let buffer = '';
  let nextId = 1;
  let spawnError = null;
  let exitedEarly = false;
  const pending = new Map();

  const rejectAllPending = (err) => {
    for (const entry of pending.values()) {
      clearTimeout(entry.timer);
      entry.reject(err);
    }
    pending.clear();
  };

  try {
    child = spawn(cmd, args, {
      stdio: ['pipe', 'pipe', 'pipe'],
      shell: false,
      env: sanitizeProbeEnv(env),
    });

    child.on('error', (err) => {
      spawnError = err;
      rejectAllPending(new Error(`Failed to spawn MCP stdio server "${cmd}": ${redactSecrets(err.message)}`));
    });

    child.stderr.on('data', (chunk) => {
      if (Buffer.byteLength(stderrText, 'utf8') >= MAX_STDERR_BYTES) return;
      stderrText += chunk.toString('utf8');
      if (Buffer.byteLength(stderrText, 'utf8') > MAX_STDERR_BYTES) {
        stderrText = stderrText.slice(0, MAX_STDERR_BYTES);
      }
    });

    child.on('exit', (code, signal) => {
      exitedEarly = true;
      const tail = stderrText.trim() ? ` (stderr: ${redactSecrets(stderrText.trim().slice(-400))})` : '';
      rejectAllPending(
        new Error(`MCP stdio server exited before responding (code=${code}, signal=${signal})${tail}`),
      );
    });

    child.stdout.on('data', (chunk) => {
      stdoutBytes += chunk.length;
      if (stdoutBytes > MAX_RESPONSE_BYTES) {
        rejectAllPending(new Error(`MCP stdio response exceeded ${MAX_RESPONSE_BYTES} byte limit`));
        return;
      }
      buffer += chunk.toString('utf8');

      let nlIdx;
      while ((nlIdx = buffer.indexOf('\n')) !== -1) {
        const rawLine = buffer.slice(0, nlIdx).replace(/\r$/, '').trim();
        buffer = buffer.slice(nlIdx + 1);
        if (!rawLine) continue;

        let msg;
        try {
          msg = JSON.parse(rawLine);
        } catch {
          continue;
        }

        if (msg && typeof msg === 'object' && msg.id !== undefined && msg.id !== null) {
          const entry = pending.get(msg.id);
          if (entry) {
            pending.delete(msg.id);
            clearTimeout(entry.timer);
            entry.resolve(msg);
          }
        }
      }
    });

    const sendRequest = (method, params = {}) => {
      if (spawnError) {
        return Promise.reject(new Error(`MCP stdio spawn error: ${redactSecrets(spawnError.message)}`));
      }
      if (exitedEarly) {
        return Promise.reject(new Error(`MCP stdio server already exited before "${method}"`));
      }

      const id = nextId++;
      const payload = JSON.stringify({ jsonrpc: '2.0', id, method, params });

      return new Promise((resolve, reject) => {
        const timer = setTimeout(() => {
          pending.delete(id);
          reject(new Error(`MCP stdio request "${method}" timed out after ${effectiveTimeout}ms`));
        }, effectiveTimeout);
        if (typeof timer.unref === 'function') timer.unref();

        pending.set(id, { resolve, reject, timer });

        try {
          child.stdin.write(`${payload}\n`, 'utf8', (writeErr) => {
            if (writeErr && pending.has(id)) {
              pending.delete(id);
              clearTimeout(timer);
              reject(new Error(`Failed writing "${method}" to stdio server: ${redactSecrets(writeErr.message)}`));
            }
          });
        } catch (err) {
          pending.delete(id);
          clearTimeout(timer);
          reject(new Error(`Failed writing "${method}" to stdio server: ${redactSecrets(err.message)}`));
        }
      });
    };

    const sendNotification = (method, params = {}) => {
      if (!child?.stdin || child.stdin.destroyed) return;
      const payload = JSON.stringify({ jsonrpc: '2.0', method, params });
      child.stdin.write(`${payload}\n`, 'utf8');
    };

    const initStart = Date.now();
    const initResp = await sendRequest('initialize', {
      protocolVersion: PROTOCOL_VERSION,
      capabilities: {},
      clientInfo: { name: 'mcpcheck-cli', version: '0.1.0' },
    });
    const initializeMs = Date.now() - initStart;

    if (initResp.error) {
      throw new Error(`MCP initialize error: ${redactSecrets(initResp.error.message || JSON.stringify(initResp.error))}`);
    }
    validateInitializeResult(initResp.result);

    sendNotification('notifications/initialized', {});

    const listStart = Date.now();
    const allTools = [];
    let cursor;
    for (let page = 0; page < 50; page++) {
      const listParams = cursor ? { cursor } : {};
      const listResp = await sendRequest('tools/list', listParams);
      if (listResp.error) {
        throw new Error(
          `MCP tools/list error: ${redactSecrets(listResp.error.message || JSON.stringify(listResp.error))}`,
        );
      }
      const pageTools = listResp.result?.tools;
      if (!Array.isArray(pageTools)) {
        throw new Error('Invalid MCP tools/list response: missing result.tools array');
      }
      allTools.push(...pageTools);
      cursor = listResp.result?.nextCursor;
      if (!cursor) break;
    }
    const toolsListMs = Date.now() - listStart;

    let fuzzResult = null;
    if (typeof fuzzTool === 'string' && fuzzTool.trim().length > 0) {
      const targetTool = fuzzTool.trim();
      try {
        const fuzzResp = await sendRequest('tools/call', {
          name: targetTool,
          arguments: { __mcpcheck_invalid__: 12345 },
        });
        const handledCleanly = Boolean(fuzzResp.error) || Boolean(fuzzResp.result?.isError);
        fuzzResult = {
          tool: targetTool,
          handledCleanly,
          isError: Boolean(fuzzResp.result?.isError),
          jsonRpcError: fuzzResp.error ? redactSecrets(fuzzResp.error.message || String(fuzzResp.error.code || '')) : null,
          responsePreview: redactSecrets(JSON.stringify(fuzzResp.error || fuzzResp.result || {}).slice(0, 240)),
        };
      } catch (err) {
        fuzzResult = {
          tool: targetTool,
          handledCleanly: false,
          isError: false,
          jsonRpcError: redactSecrets(err.message),
          responsePreview: redactSecrets(err.message),
        };
      }
    }

    const serverInfo = initResp.result.serverInfo;
    const capabilities = initResp.result.capabilities;
    const protocolVersion = initResp.result.protocolVersion || PROTOCOL_VERSION;
    const report = checkManifest(
      { tools: allTools },
      { server: serverName || serverInfo?.name || cmd },
    );

    return {
      transport: 'stdio',
      handshake: {
        ok: true,
        initializeMs,
        toolsListMs,
        protocolVersion,
        serverInfo,
        capabilities,
      },
      fuzzResult,
      report,
    };
  } finally {
    rejectAllPending(new Error('Probe session closed'));
    await cleanupChildProcess(child);
  }
}

async function readBoundedResponseText(res, maxBytes = MAX_RESPONSE_BYTES) {
  const contentLength = res.headers?.get?.('content-length');
  if (contentLength !== null && contentLength !== undefined) {
    const parsedLen = Number(contentLength);
    if (Number.isFinite(parsedLen) && parsedLen > maxBytes) {
      throw new Error(`HTTP response Content-Length (${parsedLen} bytes) exceeds ${maxBytes} byte limit`);
    }
  }

  if (res.body && typeof res.body.getReader === 'function') {
    const reader = res.body.getReader();
    const chunks = [];
    let totalBytes = 0;
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        const buf = Buffer.from(value);
        totalBytes += buf.length;
        if (totalBytes > maxBytes) {
          throw new Error(`HTTP response exceeded ${maxBytes} byte limit`);
        }
        chunks.push(buf);
      }
    } finally {
      try {
        await reader.cancel();
      } catch {
        // Ignore stream cancellation error.
      }
    }
    return Buffer.concat(chunks).toString('utf8');
  }

  const text = await res.text();
  if (Buffer.byteLength(text, 'utf8') > maxBytes) {
    throw new Error(`HTTP response exceeded ${maxBytes} byte limit`);
  }
  return text;
}

function parseJsonRpcHttpBody(rawText, contentType = '') {
  const trimmed = rawText.trim();
  if (!trimmed) return null;

  if (contentType.includes('text/event-stream') || trimmed.startsWith('event:') || trimmed.startsWith('data:')) {
    const lines = trimmed.split(/\r?\n/);
    const dataPayloads = [];
    for (const line of lines) {
      if (line.startsWith('data:')) {
        const part = line.slice(5).trim();
        if (part) dataPayloads.push(part);
      }
    }
    for (let i = dataPayloads.length - 1; i >= 0; i--) {
      try {
        return JSON.parse(dataPayloads[i]);
      } catch {
        // Continue scanning earlier SSE events.
      }
    }
    throw new Error('Invalid SSE JSON-RPC payload from HTTP MCP server');
  }

  return JSON.parse(trimmed);
}

/**
 * Probes a live HTTP JSON-RPC MCP server.
 * @param {object} options
 * @returns {Promise<object>}
 */
export async function probeHttpServer({
  url,
  authToken = null,
  timeoutMs = 10000,
  serverName = null,
  fuzzTool = null,
  fetchImpl = globalThis.fetch,
}) {
  if (typeof fetchImpl !== 'function') {
    throw new Error('fetch implementation is unavailable in this Node runtime');
  }
  const validatedUrl = validateProbeUrl(url);
  const effectiveTimeout = Number.isFinite(timeoutMs) && timeoutMs > 0 ? timeoutMs : 10000;

  let nextId = 1;
  let sessionId = null;

  const postRpc = async (method, params = {}, isNotification = false) => {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), effectiveTimeout);
    if (typeof timer.unref === 'function') timer.unref();

    const headers = {
      'content-type': 'application/json',
      accept: 'application/json, text/event-stream',
    };
    if (typeof authToken === 'string' && authToken.length > 0) {
      headers.authorization = `Bearer ${authToken}`;
    }
    if (sessionId) {
      headers['mcp-session-id'] = sessionId;
    }

    const bodyObj = isNotification
      ? { jsonrpc: '2.0', method, params }
      : { jsonrpc: '2.0', id: nextId++, method, params };

    try {
      const res = await fetchImpl(validatedUrl, {
        method: 'POST',
        headers,
        body: JSON.stringify(bodyObj),
        redirect: 'error',
        signal: controller.signal,
      });

      const returnedSession = res.headers?.get?.('mcp-session-id');
      if (returnedSession) {
        sessionId = returnedSession;
      }

      if (!res.ok) {
        const errBody = await readBoundedResponseText(res, 16 * 1024).catch(() => '');
        throw new Error(
          `HTTP ${res.status} on "${method}" from MCP server${errBody ? `: ${redactSecrets(errBody.slice(0, 200))}` : ''}`,
        );
      }

      if (isNotification || res.status === 202 || res.status === 204) {
        await readBoundedResponseText(res, 64 * 1024).catch(() => '');
        return null;
      }

      const contentType = res.headers?.get?.('content-type') || '';
      const rawText = await readBoundedResponseText(res, MAX_RESPONSE_BYTES);
      return parseJsonRpcHttpBody(rawText, contentType);
    } catch (err) {
      if (err?.name === 'AbortError') {
        throw new Error(`HTTP MCP request "${method}" timed out after ${effectiveTimeout}ms`);
      }
      throw new Error(redactSecrets(err.message));
    } finally {
      clearTimeout(timer);
    }
  };

  const initStart = Date.now();
  const initResp = await postRpc('initialize', {
    protocolVersion: PROTOCOL_VERSION,
    capabilities: {},
    clientInfo: { name: 'mcpcheck-cli', version: '0.1.0' },
  });
  const initializeMs = Date.now() - initStart;

  if (!initResp || initResp.error) {
    throw new Error(
      `MCP HTTP initialize error: ${redactSecrets(initResp?.error?.message || JSON.stringify(initResp?.error || 'empty response'))}`,
    );
  }
  validateInitializeResult(initResp.result);

  await postRpc('notifications/initialized', {}, true).catch(() => null);

  const listStart = Date.now();
  const allTools = [];
  let cursor;
  for (let page = 0; page < 50; page++) {
    const listParams = cursor ? { cursor } : {};
    const listResp = await postRpc('tools/list', listParams);
    if (!listResp || listResp.error) {
      throw new Error(
        `MCP HTTP tools/list error: ${redactSecrets(listResp?.error?.message || JSON.stringify(listResp?.error || 'empty response'))}`,
      );
    }
    const pageTools = listResp.result?.tools;
    if (!Array.isArray(pageTools)) {
      throw new Error('Invalid MCP HTTP tools/list response: missing result.tools array');
    }
    allTools.push(...pageTools);
    cursor = listResp.result?.nextCursor;
    if (!cursor) break;
  }
  const toolsListMs = Date.now() - listStart;

  let fuzzResult = null;
  if (typeof fuzzTool === 'string' && fuzzTool.trim().length > 0) {
    const targetTool = fuzzTool.trim();
    try {
      const fuzzResp = await postRpc('tools/call', {
        name: targetTool,
        arguments: { __mcpcheck_invalid__: 12345 },
      });
      const handledCleanly = Boolean(fuzzResp?.error) || Boolean(fuzzResp?.result?.isError);
      fuzzResult = {
        tool: targetTool,
        handledCleanly,
        isError: Boolean(fuzzResp?.result?.isError),
        jsonRpcError: fuzzResp?.error ? redactSecrets(fuzzResp.error.message || String(fuzzResp.error.code || '')) : null,
        responsePreview: redactSecrets(JSON.stringify(fuzzResp?.error || fuzzResp?.result || {}).slice(0, 240)),
      };
    } catch (err) {
      fuzzResult = {
        tool: targetTool,
        handledCleanly: false,
        isError: false,
        jsonRpcError: redactSecrets(err.message),
        responsePreview: redactSecrets(err.message),
      };
    }
  }

  const serverInfo = initResp.result.serverInfo;
  const capabilities = initResp.result.capabilities;
  const protocolVersion = initResp.result.protocolVersion || PROTOCOL_VERSION;
  const parsedUrl = new URL(validatedUrl);
  const report = checkManifest(
    { tools: allTools },
    { server: serverName || serverInfo?.name || parsedUrl.hostname },
  );

  return {
    transport: 'http',
    handshake: {
      ok: true,
      initializeMs,
      toolsListMs,
      protocolVersion,
      serverInfo,
      capabilities,
    },
    fuzzResult,
    report,
  };
}
