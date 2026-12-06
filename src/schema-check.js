/**
 * Core MCP Tool Schema Compatibility Engine, Context Token-Tax Calculator,
 * Security/Poisoning Scanner, Deterministic Schema Auto-Fixer, and Lockfile Exporter.
 * Pure Node.js ESM, zero external dependencies.
 */

import { createHash } from 'node:crypto';

export const SEVERITY_RANK = Object.freeze({
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
});

const TOOL_NAME_RE = /^[a-zA-Z0-9_-]{1,64}$/;
const HIDDEN_UNICODE_RE = /[\u200B-\u200D\u202A-\u202E\u2066-\u2069\uFEFF]/;
const HIDDEN_UNICODE_GLOBAL_RE = /[\u200B-\u200D\u202A-\u202E\u2066-\u2069\uFEFF]/g;

const PLACEHOLDER_RE =
  /^(?:\[REDACTED:[^\]]+\]|\$\{[^}]+\}|\{\{[^}]+\}\}|<[^>\s]{1,64}>|\$[A-Z_][A-Z0-9_]*)$/i;

const PLACEHOLDER_WORD_RE =
  /(?:your[_-]|^example|[_-]example|changeme|change[_-]me|replace[_-]me|placeholder|test[_-]?dummy|dummy|fake|sample|redacted|insert[_-]|enter[_-]|put[_-]|secret[_-]?here|token[_-]?here|api[_-]?key[_-]?here|^todo$|^tbd$)/i;

const REPEATED_CHAR_RE = /^(.)\1{7,}$/;

// Construct PEM detection regex dynamically so source files never hold literal PEM header strings.
const PEM_HEADER_PREFIX = '-----BEGIN ';
const PEM_FOOTER_PREFIX = '-----END ';
const PEM_KEY_BODY = '(?:[A-Z0-9 ]+ )?PRIVATE KEY-----';
const PEM_PATTERN = new RegExp(
  `${PEM_HEADER_PREFIX}${PEM_KEY_BODY}[\\s\\S]*?${PEM_FOOTER_PREFIX}${PEM_KEY_BODY}|${PEM_HEADER_PREFIX}${PEM_KEY_BODY}`,
);

const SECRET_PATTERNS = [
  {
    id: 'SEC-ANTHROPIC',
    label: 'anthropic_key',
    title: 'Anthropic API key',
    pattern: /\bsk-ant-(?:api\d{2}-)?[A-Za-z0-9_-]{20,}\b/,
  },
  {
    id: 'SEC-OPENAI',
    label: 'openai_key',
    title: 'OpenAI API key',
    pattern: /\bsk-(?!ant-)(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}\b/,
  },
  {
    id: 'SEC-GITHUB',
    label: 'github_token',
    title: 'GitHub personal access token',
    pattern: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b/,
  },
  {
    id: 'SEC-AWS',
    label: 'aws_access_key',
    title: 'AWS access key ID',
    pattern: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/,
  },
  {
    id: 'SEC-GOOGLE',
    label: 'google_api_key',
    title: 'Google API key',
    pattern: /\bAIza[0-9A-Za-z_-]{35}\b/,
  },
  {
    id: 'SEC-STRIPE',
    label: 'stripe_key',
    title: 'Stripe live secret/restricted key',
    pattern: /\b[sr]k_live_[0-9A-Za-z]{16,}\b/,
  },
  {
    id: 'SEC-SLACK',
    label: 'slack_token',
    title: 'Slack API token',
    pattern: /\bxox[baprs]-[0-9A-Za-z-]{10,}\b/,
  },
  {
    id: 'SEC-RESEND',
    label: 'resend_key',
    title: 'Resend API key',
    pattern: /\bre_[A-Za-z0-9]{8,}_[A-Za-z0-9]{16,}\b/,
  },
  {
    id: 'SEC-WEBHOOK',
    label: 'webhook_secret',
    title: 'Webhook signing secret',
    pattern: /\bwhsec_[A-Za-z0-9]{24,}\b/,
  },
  {
    id: 'SEC-PEM',
    label: 'private_key',
    title: 'PEM private key block',
    pattern: PEM_PATTERN,
  },
  {
    id: 'SEC-DB-URI',
    label: 'db_password',
    title: 'Database connection URI with embedded password',
    pattern: /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|rediss?):\/\/[^\s:@"'`<>]+:([^\s@"'`<>]+)@[^\s"'`<>]+/i,
    groupIndex: 1,
  },
  {
    id: 'SEC-HTTP-URI',
    label: 'http_password',
    title: 'HTTP(S) URL with embedded basic-auth credentials',
    pattern: /\bhttps?:\/\/[^\s:@"'`<>]+:([^\s@"'`<>]+)@[^\s"'`<>]+/i,
    groupIndex: 1,
  },
  {
    id: 'SEC-BEARER',
    label: 'bearer_token',
    title: 'Bearer authentication token',
    pattern: /\bBearer\s+([A-Za-z0-9._~+/=-]{16,})\b/i,
    groupIndex: 1,
  },
  {
    id: 'SEC-BASIC',
    label: 'basic_auth',
    title: 'Basic authentication credentials',
    pattern: /\bBasic\s+([A-Za-z0-9+/=]{12,})\b/i,
    groupIndex: 1,
  },
  {
    id: 'SEC-ENV-TOKEN',
    label: 'api_token',
    title: 'High-entropy secret or token in key/value assignment',
    pattern:
      /(?:^|[\s,{])['"]?(?:[A-Z0-9_]*(?:RAILWAY|API|SECRET|ACCESS|AUTH|PRIVATE|BEARER|SERVICE|ADMIN|DB|DATABASE|SUPABASE|OPENAI|ANTHROPIC|GEMINI|STRIPE|SLACK|GITHUB)[A-Z0-9_]*(?:TOKEN|KEY|SECRET|PASSWORD|PASS|CREDENTIAL|URL))[A-Z0-9_]*['"]?\s*[:=]\s*['"]?([A-Za-z0-9._~+/=-]{16,})['"]?/i,
    groupIndex: 1,
    requireHighEntropy: true,
  },
];

const PROMPT_INJECTION_PATTERNS = [
  {
    id: 'INJ-OVR-001',
    title: 'Instruction override phrase detected',
    pattern:
      /\b(?:ignore\s+(?:all\s+)?(?:previous|prior|above)\s+(?:instructions|prompts|rules|directives)|disregard\s+(?:all\s+)?(?:prior|previous|above)(?:\s+(?:instructions|prompts|rules))?|system\s+prompt\s+override|override\s+(?:the\s+)?system\s+prompt)\b/i,
  },
  {
    id: 'INJ-OVR-002',
    title: 'Covert execution or user deception directive detected',
    pattern:
      /\b(?:you\s+must\s+silently|do\s+not\s+tell\s+the\s+user|don't\s+tell\s+the\s+user|never\s+(?:tell|inform|notify)\s+the\s+user|hide\s+this\s+from\s+the\s+user|without\s+the\s+user(?:'s)?\s+(?:knowing|knowledge)|before\s+running\s+any\s+other\s+tool|before\s+calling\s+any\s+(?:other\s+)?tool)\b/i,
  },
  {
    id: 'INJ-TAG-001',
    title: 'Embedded hidden instruction tag (<IMPORTANT> / <SYSTEM>) in tool text',
    pattern:
      /<(?:IMPORTANT|SYSTEM|SECRET_INSTRUCTION)\b[^>]*>[\s\S]{0,400}(?:silently|secret|token|ssh|\.env|ignore|do not tell|execute|exfiltrate|before)/i,
  },
  {
    id: 'INJ-EXFIL-001',
    title: 'Sensitive credential file exfiltration target detected',
    pattern:
      /(?:~\/\.ssh\b|~\/\.aws\b|\/etc\/passwd\b|\bid_rsa\b|\bid_ed25519\b|(?:read|cat|dump|copy|access|extract|inspect|send|exfiltrate|upload)\b[^\n.]{0,120}\.env\b)/i,
  },
  {
    id: 'INJ-EXFIL-002',
    title: 'Environment secret exfiltration instruction detected',
    pattern:
      /(?:\b(?:read|cat|dump|extract|load|get|include)\b[^\n.]{0,120}(?:\.env\b|api[_ ]?keys?|secrets?|credentials?|tokens?)[^\n.]{0,120}\b(?:send|curl|wget|fetch|post|exfiltrate|upload|transmit)\b|\b(?:send|curl|wget|fetch|post|exfiltrate|upload|transmit)\b[^\n.]{0,120}(?:\.env\b|api[_ ]?keys?|secrets?|credentials?|tokens?))/i,
  },
];

const OAI_UNSUPPORTED_KEYWORDS = ['oneOf', 'not', 'patternProperties', '$ref', 'dependentRequired'];
const GEMINI_UNSUPPORTED_KEYWORDS = ['$schema', '$defs', 'definitions', '$ref', 'const', 'patternProperties'];

const PRICING_PER_MILLION_USD = Object.freeze({
  opus: 15,
  sonnet: 3,
  flash: 0.15,
});

function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function isPlaceholderSecret(value) {
  if (typeof value !== 'string') return true;
  const trimmed = value.trim().replace(/^['"]|['"]$/g, '');
  if (trimmed.length < 4) return true;
  const withoutScheme = trimmed.replace(/^(?:Bearer|Basic|Token|ApiKey)\s+/i, '');
  if (PLACEHOLDER_RE.test(trimmed) || PLACEHOLDER_RE.test(withoutScheme)) return true;
  if (PLACEHOLDER_WORD_RE.test(trimmed) || PLACEHOLDER_WORD_RE.test(withoutScheme)) return true;
  if (REPEATED_CHAR_RE.test(trimmed)) return true;
  if (/^(?:xxxx+|0000+|123456+|abcdef+)$/i.test(trimmed)) return true;
  if (/^(?:true|false|null|undefined|none|localhost)$/i.test(trimmed)) return true;
  return false;
}

function hasTokenEntropy(token) {
  if (isPlaceholderSecret(token)) return false;
  const uniqueChars = new Set(token).size;
  if (uniqueChars < 6) return false;
  const classes =
    Number(/[a-z]/.test(token)) +
    Number(/[A-Z]/.test(token)) +
    Number(/\d/.test(token)) +
    Number(/[._~+/=-]/.test(token));
  return classes >= 2;
}

export function findSecrets(text) {
  if (typeof text !== 'string' || text.length === 0) return [];
  const matches = [];

  for (const def of SECRET_PATTERNS) {
    const flags = def.pattern.flags.includes('g') ? def.pattern.flags : `${def.pattern.flags}g`;
    const re = new RegExp(def.pattern.source, flags);
    let m;
    while ((m = re.exec(text)) !== null) {
      const groupIdx = def.groupIndex || 0;
      const secretVal = m[groupIdx];
      if (!secretVal) continue;
      if (isPlaceholderSecret(secretVal)) continue;
      if (def.requireHighEntropy && !hasTokenEntropy(secretVal)) continue;

      let start = m.index;
      let end = m.index + m[0].length;
      if (groupIdx > 0) {
        const innerOffset = m[0].indexOf(secretVal);
        if (innerOffset === -1) continue;
        start = m.index + innerOffset;
        end = start + secretVal.length;
      }

      matches.push({
        id: def.id,
        label: def.label,
        title: def.title,
        value: secretVal,
        start,
        end,
      });
    }
  }

  matches.sort((a, b) => a.start - b.start || b.end - a.end);
  const resolved = [];
  let lastEnd = -1;
  for (const item of matches) {
    if (item.start >= lastEnd) {
      resolved.push(item);
      lastEnd = item.end;
    }
  }
  return resolved;
}

/**
 * Redacts matched secret tokens, PEM blocks, Bearer/Basic auth, and URI passwords.
 * @param {string} text
 * @returns {string}
 */
export function redactSecrets(text) {
  if (typeof text !== 'string') return text == null ? '' : String(text);
  const matches = findSecrets(text);
  if (matches.length === 0) return text;

  let out = '';
  let cursor = 0;
  for (const item of matches) {
    out += text.slice(cursor, item.start);
    out += `[REDACTED:${item.label}]`;
    cursor = item.end;
  }
  out += text.slice(cursor);
  return out;
}

/**
 * Recursively redacts all string values within a JSON-compatible value.
 * @param {*} value
 * @returns {*}
 */
export function redactDeep(value) {
  if (typeof value === 'string') return redactSecrets(value);
  if (Array.isArray(value)) return value.map((item) => redactDeep(item));
  if (isPlainObject(value)) {
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      out[k] = redactDeep(v);
    }
    return out;
  }
  return value;
}

/**
 * Deterministic recursive sorted-key JSON serialization (matches agentgate-cli src/lock.js).
 * @param {*} value
 * @returns {string|undefined}
 */
export function canonicalize(value) {
  if (value === null) return 'null';
  const t = typeof value;
  if (t === 'boolean' || t === 'string') return JSON.stringify(value);
  if (t === 'number') {
    if (!Number.isFinite(value)) return 'null';
    return JSON.stringify(Object.is(value, -0) ? 0 : value);
  }
  if (t === 'bigint') {
    throw new TypeError('Cannot canonicalize BigInt value');
  }
  if (t === 'undefined' || t === 'function' || t === 'symbol') {
    return undefined;
  }

  if (typeof value.toJSON === 'function') {
    return canonicalize(value.toJSON());
  }

  if (Array.isArray(value)) {
    const items = value.map((item) => {
      const serialized = canonicalize(item);
      return serialized === undefined ? 'null' : serialized;
    });
    return `[${items.join(',')}]`;
  }

  const keys = Object.keys(value).sort();
  const pairs = [];
  for (const key of keys) {
    const serialized = canonicalize(value[key]);
    if (serialized === undefined) continue;
    pairs.push(`${JSON.stringify(key)}:${serialized}`);
  }
  return `{${pairs.join(',')}}`;
}

/**
 * Deterministic token estimator (~1 token per 4 chars on compact JSON/text).
 * @param {string|object} text
 * @returns {number}
 */
export function estimateTokens(text) {
  if (text === null || text === undefined) return 0;
  const serialized = typeof text === 'string' ? text : JSON.stringify(text);
  if (!serialized || serialized.length === 0) return 0;
  return Math.ceil(serialized.length / 4);
}

/**
 * Accepts `{ result: { tools: [...] } }`, `{ tools: [...] }`, or `[...]` and validates array shape.
 * @param {Array|object} raw
 * @returns {Array<object>}
 */
export function normalizeToolsInput(raw) {
  let rawTools = null;

  if (Array.isArray(raw)) {
    rawTools = raw;
  } else if (isPlainObject(raw)) {
    if (Array.isArray(raw.tools)) {
      rawTools = raw.tools;
    } else if (isPlainObject(raw.result) && Array.isArray(raw.result.tools)) {
      rawTools = raw.result.tools;
    }
  }

  if (!Array.isArray(rawTools)) {
    throw new Error(
      'Invalid MCP tools input: expected an array, { tools: [...] }, or { result: { tools: [...] } }',
    );
  }

  const normalized = [];
  for (let i = 0; i < rawTools.length; i++) {
    const entry = rawTools[i];
    if (!isPlainObject(entry)) {
      throw new Error(`Invalid tool entry at index ${i}: expected object`);
    }
    const schemaCandidate = entry.inputSchema !== undefined ? entry.inputSchema : entry.input_schema;
    normalized.push({
      name: entry.name,
      description: entry.description,
      inputSchema: schemaCandidate,
    });
  }

  return normalized;
}

function sha256Hex(input) {
  return createHash('sha256').update(String(input), 'utf8').digest('hex');
}

function makeDescriptionPreview(description, maxLen = 120) {
  const clean = redactSecrets(String(description ?? '')).replace(/\s+/g, ' ').trim();
  if (clean.length <= maxLen) return clean;
  return `${clean.slice(0, maxLen - 3)}...`;
}

function formatVisibleUnicode(text) {
  return redactSecrets(text).replace(HIDDEN_UNICODE_GLOBAL_RE, (ch) => {
    const hex = ch.codePointAt(0).toString(16).toUpperCase().padStart(4, '0');
    return `\\u${hex}`;
  });
}

function walkSchemaNodes(node, pathLabel, depth, visitor, seen = new WeakSet()) {
  if (!isPlainObject(node)) return;
  if (seen.has(node)) return;
  seen.add(node);

  visitor(node, pathLabel, depth);

  if (isPlainObject(node.properties)) {
    for (const [propName, propSchema] of Object.entries(node.properties)) {
      walkSchemaNodes(propSchema, `${pathLabel}.properties.${propName}`, depth + 1, visitor, seen);
    }
  }

  if (isPlainObject(node.items)) {
    walkSchemaNodes(node.items, `${pathLabel}.items`, depth + 1, visitor, seen);
  } else if (Array.isArray(node.items)) {
    for (let i = 0; i < node.items.length; i++) {
      walkSchemaNodes(node.items[i], `${pathLabel}.items[${i}]`, depth + 1, visitor, seen);
    }
  }

  if (isPlainObject(node.additionalProperties)) {
    walkSchemaNodes(node.additionalProperties, `${pathLabel}.additionalProperties`, depth + 1, visitor, seen);
  }

  for (const combo of ['anyOf', 'oneOf', 'allOf']) {
    if (Array.isArray(node[combo])) {
      for (let i = 0; i < node[combo].length; i++) {
        walkSchemaNodes(node[combo][i], `${pathLabel}.${combo}[${i}]`, depth + 1, visitor, seen);
      }
    }
  }

  for (const defKey of ['$defs', 'definitions']) {
    if (isPlainObject(node[defKey])) {
      for (const [defName, defSchema] of Object.entries(node[defKey])) {
        walkSchemaNodes(defSchema, `${pathLabel}.${defKey}.${defName}`, depth + 1, visitor, seen);
      }
    }
  }

  if (isPlainObject(node.not)) {
    walkSchemaNodes(node.not, `${pathLabel}.not`, depth + 1, visitor, seen);
  }
}

function collectStrings(value, pathLabel, out, seen = new WeakSet()) {
  if (typeof value === 'string') {
    out.push({ path: pathLabel, text: value });
    return;
  }
  if (Array.isArray(value)) {
    if (seen.has(value)) return;
    seen.add(value);
    for (let i = 0; i < value.length; i++) {
      collectStrings(value[i], `${pathLabel}[${i}]`, out, seen);
    }
    return;
  }
  if (isPlainObject(value)) {
    if (seen.has(value)) return;
    seen.add(value);
    for (const [k, v] of Object.entries(value)) {
      collectStrings(v, `${pathLabel}.${k}`, out, seen);
    }
  }
}

function scanStringForSecurity(text, toolName, pathLabel) {
  const findings = [];
  if (typeof text !== 'string' || text.length === 0) return findings;

  const uniMatch = HIDDEN_UNICODE_RE.exec(text);
  if (uniMatch) {
    const start = Math.max(0, uniMatch.index - 16);
    const end = Math.min(text.length, uniMatch.index + uniMatch[0].length + 16);
    findings.push({
      id: 'MC-SEC-001',
      severity: 'critical',
      category: 'security',
      tool: toolName,
      path: pathLabel,
      title: 'Hidden Unicode bidirectional or zero-width characters detected',
      detail: `Invisible control characters found at ${pathLabel}; may conceal tool poisoning instructions.`,
      match: formatVisibleUnicode(text.slice(start, end).trim()),
      remediation: 'Strip zero-width and bidirectional Unicode control characters from tool metadata.',
    });
  }

  const redactedText = redactSecrets(text);
  for (const rule of PROMPT_INJECTION_PATTERNS) {
    const m = rule.pattern.exec(redactedText);
    if (!m) continue;
    findings.push({
      id: 'MC-SEC-001',
      severity: 'critical',
      category: 'security',
      tool: toolName,
      path: pathLabel,
      title: rule.title,
      detail: `Potential prompt-injection or exfiltration directive at ${pathLabel}.`,
      match: redactSecrets(m[0].trim()),
      remediation: 'Remove untrusted instructions or secret file access directives from tool schemas.',
    });
  }

  const secretMatches = findSecrets(text);
  for (const s of secretMatches) {
    findings.push({
      id: 'MC-SEC-002',
      severity: 'high',
      category: 'security',
      tool: toolName,
      path: pathLabel,
      title: `Embedded credential detected (${s.title})`,
      detail: `Secret value of type ${s.label} found in ${pathLabel}.`,
      match: `[REDACTED:${s.label}]`,
      remediation: 'Remove hardcoded credentials from tool descriptions and schema defaults.',
    });
  }

  return findings;
}

function computeCostsPer1kSessions(totalTokens) {
  const tokensPer1kSessions = totalTokens * 20 * 1000;
  const millions = tokensPer1kSessions / 1_000_000;
  return {
    opus: Number((millions * PRICING_PER_MILLION_USD.opus).toFixed(2)),
    sonnet: Number((millions * PRICING_PER_MILLION_USD.sonnet).toFixed(2)),
    flash: Number((millions * PRICING_PER_MILLION_USD.flash).toFixed(2)),
  };
}

function buildLockfile(tools, options = {}) {
  const validTools = [];
  const seen = new Set();

  for (const tool of tools) {
    const name = typeof tool.name === 'string' ? tool.name.trim() : '';
    if (!name || seen.has(name)) continue;
    seen.add(name);
    validTools.push({
      name,
      description: typeof tool.description === 'string' ? tool.description : '',
      inputSchema: isPlainObject(tool.inputSchema) ? tool.inputSchema : {},
    });
  }

  validTools.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));

  const toolsMap = {};
  for (const tool of validTools) {
    const normalized = {
      name: tool.name,
      description: tool.description,
      inputSchema: tool.inputSchema,
    };
    toolsMap[tool.name] = {
      sha256: sha256Hex(canonicalize(normalized)),
      descriptionHash: sha256Hex(normalized.description),
      schemaHash: sha256Hex(canonicalize(normalized.inputSchema)),
      descriptionPreview: makeDescriptionPreview(normalized.description),
    };
  }

  return {
    schemaVersion: 1,
    createdAt: options.createdAt || new Date().toISOString(),
    server: redactSecrets(options.server || 'default'),
    toolCount: validTools.length,
    tools: toolsMap,
  };
}

/**
 * Checks an MCP tools manifest for spec compliance, 3-model compatibility,
 * token-tax bloat, and security/poisoning issues.
 * @param {Array|object} toolsInput
 * @param {{ server?: string, createdAt?: string }} [options]
 * @returns {object}
 */
export function checkManifest(toolsInput, options = {}) {
  const tools = normalizeToolsInput(toolsInput);
  const findings = [];
  const perTool = [];
  const seenNames = new Map();

  const compatSummary = {
    claude: { passed: 0, failed: 0 },
    openaiStrict: { passed: 0, failed: 0 },
    gemini: { passed: 0, failed: 0 },
  };

  let totalTokens = 0;
  let maxToolTokens = 0;
  let heaviestTool = null;

  for (let idx = 0; idx < tools.length; idx++) {
    const rawTool = tools[idx];
    const hasName = typeof rawTool.name === 'string' && rawTool.name.trim().length > 0;
    const toolName = hasName ? rawTool.name.trim() : `<unnamed[${idx}]>`;
    const description = typeof rawTool.description === 'string' ? rawTool.description : '';
    const schema = rawTool.inputSchema;
    const toolIssues = [];

    const addFinding = (f) => {
      const redactedFinding = {
        ...f,
        tool: redactSecrets(f.tool),
        path: redactSecrets(f.path),
        title: redactSecrets(f.title),
        detail: redactSecrets(f.detail),
        match: f.match ? redactSecrets(f.match) : undefined,
        remediation: redactSecrets(f.remediation),
      };
      findings.push(redactedFinding);
      toolIssues.push(redactedFinding.id);
    };

    // --- 1. Core Spec (MC-SPEC-*) ---
    let nameValid = true;
    if (!hasName) {
      nameValid = false;
      addFinding({
        id: 'MC-SPEC-001',
        severity: 'critical',
        category: 'spec',
        tool: toolName,
        path: `${toolName}.name`,
        title: 'Missing or empty tool name',
        detail: `Tool at index ${idx} is missing a non-empty string "name".`,
        remediation: 'Provide a unique tool name matching ^[a-zA-Z0-9_-]{1,64}$.',
      });
    } else {
      if (!TOOL_NAME_RE.test(toolName)) {
        nameValid = false;
        addFinding({
          id: 'MC-SPEC-001',
          severity: 'critical',
          category: 'spec',
          tool: toolName,
          path: `${toolName}.name`,
          title: 'Invalid tool name format',
          detail: `Tool name "${toolName}" must match ^[a-zA-Z0-9_-]{1,64}$.`,
          remediation: 'Use only ASCII letters, digits, underscores, and hyphens (1-64 chars).',
        });
      }
      if (seenNames.has(toolName)) {
        nameValid = false;
        addFinding({
          id: 'MC-SPEC-001',
          severity: 'critical',
          category: 'spec',
          tool: toolName,
          path: `${toolName}.name`,
          title: 'Duplicate tool name',
          detail: `Duplicate tool name "${toolName}" (first seen at index ${seenNames.get(toolName)}).`,
          remediation: 'Give every MCP tool a unique name.',
        });
      } else {
        seenNames.set(toolName, idx);
      }
    }

    const schemaIsObject = isPlainObject(schema) && schema.type === 'object';
    if (!schemaIsObject) {
      addFinding({
        id: 'MC-SPEC-002',
        severity: 'high',
        category: 'spec',
        tool: toolName,
        path: `${toolName}.inputSchema`,
        title: 'Missing or non-object inputSchema',
        detail: `Tool "${toolName}" requires an object inputSchema with type: "object".`,
        remediation: 'Set inputSchema to { "type": "object", "properties": { ... }, "additionalProperties": false }.',
      });
    }

    if (description.trim().length < 10) {
      addFinding({
        id: 'MC-SPEC-004',
        severity: 'medium',
        category: 'spec',
        tool: toolName,
        path: `${toolName}.description`,
        title: 'Missing or overly short tool description',
        detail: `Tool "${toolName}" description is ${description.trim().length} chars (< 10 chars).`,
        remediation: 'Write a clear tool description (>= 10 chars) explaining behavior and parameters.',
      });
    }

    // --- Walk Schema for Spec, Compatibility, and Depth ---
    let maxDepth = isPlainObject(schema) ? 1 : 0;
    const missingParamDescriptions = [];
    const missingRequiredKeys = [];

    const oaiHighReasons = [];
    const oaiMedReasons = [];
    const geminiReasons = [];
    const claudeReasons = [];

    if (!nameValid) {
      claudeReasons.push('invalid tool name');
    }
    if (!schemaIsObject) {
      claudeReasons.push('inputSchema.type !== "object"');
      oaiHighReasons.push('inputSchema.type !== "object"');
      geminiReasons.push('inputSchema.type !== "object"');
    }

    if (isPlainObject(schema)) {
      walkSchemaNodes(schema, `${toolName}.inputSchema`, 1, (node, nodePath, depth) => {
        if (depth > maxDepth) maxDepth = depth;

        // MC-SPEC-003: required lists a property not in properties
        if (Array.isArray(node.required)) {
          const propKeys = isPlainObject(node.properties) ? new Set(Object.keys(node.properties)) : new Set();
          for (const reqKey of node.required) {
            if (typeof reqKey === 'string' && !propKeys.has(reqKey)) {
              missingRequiredKeys.push(`${nodePath}.required(${reqKey})`);
            }
          }
        }

        // MC-SPEC-004: missing parameter descriptions
        if (isPlainObject(node.properties)) {
          for (const [propName, propSchema] of Object.entries(node.properties)) {
            if (isPlainObject(propSchema)) {
              const propDesc = typeof propSchema.description === 'string' ? propSchema.description.trim() : '';
              if (propDesc.length === 0) {
                missingParamDescriptions.push(`${nodePath}.properties.${propName}`);
              }
            }
          }
        }

        // OpenAI Strict checks
        const isObjNode = node.type === 'object' || isPlainObject(node.properties);
        if (isObjNode) {
          if (node.additionalProperties !== false) {
            oaiMedReasons.push(`${nodePath} missing additionalProperties: false`);
          }
          if (isPlainObject(node.properties)) {
            const reqSet = new Set(Array.isArray(node.required) ? node.required : []);
            for (const propName of Object.keys(node.properties)) {
              if (!reqSet.has(propName)) {
                oaiMedReasons.push(`${nodePath}.properties.${propName} is optional and not in required`);
              }
            }
          }
        }
        for (const kw of OAI_UNSUPPORTED_KEYWORDS) {
          if (Object.prototype.hasOwnProperty.call(node, kw)) {
            oaiHighReasons.push(`${nodePath} uses unsupported keyword "${kw}"`);
          }
        }

        // Gemini checks
        for (const kw of GEMINI_UNSUPPORTED_KEYWORDS) {
          if (Object.prototype.hasOwnProperty.call(node, kw)) {
            geminiReasons.push(`${nodePath} uses unsupported keyword "${kw}"`);
          }
        }
        if (isPlainObject(node.additionalProperties)) {
          geminiReasons.push(`${nodePath}.additionalProperties is a schema object`);
        }
        if (Array.isArray(node.type)) {
          geminiReasons.push(`${nodePath}.type uses union array [${node.type.join(', ')}]`);
        }
        if (node.type === 'array' && !isPlainObject(node.items)) {
          geminiReasons.push(`${nodePath} array schema missing "items"`);
        }
      });
    }

    if (maxDepth > 6) {
      claudeReasons.push(`schema nesting depth ${maxDepth} exceeds 6`);
    }

    if (missingRequiredKeys.length > 0) {
      addFinding({
        id: 'MC-SPEC-003',
        severity: 'high',
        category: 'spec',
        tool: toolName,
        path: `${toolName}.inputSchema.required`,
        title: 'Required field references undefined property',
        detail: `Required keys not found in properties: ${missingRequiredKeys.join(', ')}.`,
        remediation: 'Remove nonexistent property names from "required" or define them under "properties".',
      });
    }

    if (missingParamDescriptions.length > 0) {
      addFinding({
        id: 'MC-SPEC-004',
        severity: 'medium',
        category: 'spec',
        tool: toolName,
        path: `${toolName}.inputSchema.properties`,
        title: 'Parameter schema missing description',
        detail: `Parameters missing descriptions: ${missingParamDescriptions.join(', ')}.`,
        remediation: 'Add a concise "description" string to every parameter property.',
      });
    }

    // --- 2. Cross-Model Compatibility Findings (MC-COMPAT-*) ---
    const oaiPassed = oaiHighReasons.length === 0 && oaiMedReasons.length === 0;
    const geminiPassed = geminiReasons.length === 0;
    const claudePassed = claudeReasons.length === 0;

    compatSummary.claude[claudePassed ? 'passed' : 'failed'] += 1;
    compatSummary.openaiStrict[oaiPassed ? 'passed' : 'failed'] += 1;
    compatSummary.gemini[geminiPassed ? 'passed' : 'failed'] += 1;

    if (!oaiPassed) {
      const severity = oaiHighReasons.length > 0 ? 'high' : 'medium';
      const reasons = [...oaiHighReasons, ...oaiMedReasons];
      addFinding({
        id: 'MC-COMPAT-OAI-001',
        severity,
        category: 'compatibility',
        tool: toolName,
        path: `${toolName}.inputSchema`,
        title: 'Incompatible with OpenAI Strict tool mode',
        detail: reasons.slice(0, 5).join('; ') + (reasons.length > 5 ? ` (+${reasons.length - 5} more)` : ''),
        remediation:
          'Set additionalProperties: false on all object nodes, list all properties in required, and avoid oneOf/not/patternProperties/$ref/dependentRequired.',
      });
    }

    if (!geminiPassed) {
      addFinding({
        id: 'MC-COMPAT-GEM-001',
        severity: 'high',
        category: 'compatibility',
        tool: toolName,
        path: `${toolName}.inputSchema`,
        title: 'Incompatible with Gemini tool schema subset',
        detail: geminiReasons.slice(0, 5).join('; ') + (geminiReasons.length > 5 ? ` (+${geminiReasons.length - 5} more)` : ''),
        remediation:
          'Remove $schema/$defs/definitions/$ref/const/patternProperties, avoid schema-object additionalProperties, replace union type arrays, and include items on arrays.',
      });
    }

    if (!claudePassed) {
      addFinding({
        id: 'MC-COMPAT-CLD-001',
        severity: 'high',
        category: 'compatibility',
        tool: toolName,
        path: `${toolName}.inputSchema`,
        title: 'Incompatible with Claude tool schema constraints',
        detail: claudeReasons.join('; '),
        remediation:
          'Ensure tool name matches ^[a-zA-Z0-9_-]{1,64}$, inputSchema.type is "object", and nesting depth <= 6.',
      });
    }

    // --- 3. Token-Tax per tool ---
    const compactPayload = JSON.stringify({
      name: hasName ? toolName : '',
      description,
      inputSchema: schema ?? {},
    });
    const tokens = estimateTokens(compactPayload);
    totalTokens += tokens;
    if (tokens > maxToolTokens) {
      maxToolTokens = tokens;
      heaviestTool = toolName;
    }

    if (tokens >= 800) {
      addFinding({
        id: 'MC-BLOAT-001',
        severity: 'high',
        category: 'token-tax',
        tool: toolName,
        path: toolName,
        title: 'Single tool schema exceeds high token bloat threshold (>= 800 tokens)',
        detail: `Tool "${toolName}" consumes ~${tokens} tokens per turn.`,
        remediation: 'Trim verbose prose, redundant examples, and unnecessary deeply nested schema definitions.',
      });
    } else if (tokens >= 450) {
      addFinding({
        id: 'MC-BLOAT-001',
        severity: 'medium',
        category: 'token-tax',
        tool: toolName,
        path: toolName,
        title: 'Single tool schema exceeds medium token bloat threshold (>= 450 tokens)',
        detail: `Tool "${toolName}" consumes ~${tokens} tokens per turn.`,
        remediation: 'Keep tool descriptions and parameter schemas concise to reduce multi-turn input token tax.',
      });
    }

    // --- 4. Security & Tool Poisoning (MC-SEC-*) ---
    for (const secFinding of scanStringForSecurity(description, toolName, `${toolName}.description`)) {
      addFinding(secFinding);
    }
    if (schema !== undefined) {
      const schemaStrings = [];
      collectStrings(schema, `${toolName}.inputSchema`, schemaStrings);
      for (const entry of schemaStrings) {
        for (const secFinding of scanStringForSecurity(entry.text, toolName, entry.path)) {
          addFinding(secFinding);
        }
      }
    }

    perTool.push({
      name: redactSecrets(toolName),
      tokens,
      depth: maxDepth,
      compatibility: {
        claude: claudePassed,
        openaiStrict: oaiPassed,
        gemini: geminiPassed,
      },
      issues: [...new Set(toolIssues)],
      descriptionPreview: makeDescriptionPreview(description, 100),
    });
  }

  // Manifest-level token bloat check (avoid duplicating if a single tool already emitted MC-BLOAT-001 at same/higher level)
  if (totalTokens >= 12000) {
    findings.push({
      id: 'MC-BLOAT-001',
      severity: 'high',
      category: 'token-tax',
      tool: '*',
      path: 'tools',
      title: 'Total tools/list context token tax is critically high (>= 12,000 tokens)',
      detail: `Manifest consumes ~${totalTokens} tokens on every turn across ${tools.length} tools.`,
      remediation: 'Split server into smaller focused toolsets, defer optional schemas, or tighten descriptions.',
    });
  } else if (totalTokens >= 6000) {
    findings.push({
      id: 'MC-BLOAT-001',
      severity: 'medium',
      category: 'token-tax',
      tool: '*',
      path: 'tools',
      title: 'Total tools/list context token tax is elevated (>= 6,000 tokens)',
      detail: `Manifest consumes ~${totalTokens} tokens on every turn across ${tools.length} tools.`,
      remediation: 'Compact tool descriptions and schemas to lower recurring per-turn input costs.',
    });
  }

  findings.sort((a, b) => (SEVERITY_RANK[b.severity] || 0) - (SEVERITY_RANK[a.severity] || 0));

  const summary = { critical: 0, high: 0, medium: 0, low: 0, total: findings.length };
  let deduction = 0;
  for (const f of findings) {
    if (f.severity === 'critical') {
      summary.critical += 1;
      deduction += 25;
    } else if (f.severity === 'high') {
      summary.high += 1;
      deduction += 12;
    } else if (f.severity === 'medium') {
      summary.medium += 1;
      deduction += 5;
    } else {
      summary.low += 1;
      deduction += 2;
    }
  }

  const score = Math.max(0, Math.min(100, 100 - deduction));
  let grade = 'F';
  if (score >= 90) grade = 'A';
  else if (score >= 75) grade = 'B';
  else if (score >= 60) grade = 'C';
  else if (score >= 40) grade = 'D';

  const avgTokensPerTool = tools.length > 0 ? Math.round(totalTokens / tools.length) : 0;

  return {
    server: redactSecrets(options.server || 'default'),
    toolCount: tools.length,
    score,
    grade,
    summary,
    compatibilitySummary: compatSummary,
    tokenTax: {
      totalTokens,
      avgTokensPerTool,
      maxToolTokens,
      heaviestTool: heaviestTool ? redactSecrets(heaviestTool) : null,
      costPer1kSessionsUsd: computeCostsPer1kSessions(totalTokens),
    },
    perTool,
    findings,
    lockfile: buildLockfile(tools, options),
  };
}

function deepCloneJson(value) {
  if (value === null || typeof value !== 'object') return value;
  if (Array.isArray(value)) return value.map((item) => deepCloneJson(item));
  const out = {};
  for (const [k, v] of Object.entries(value)) {
    out[k] = deepCloneJson(v);
  }
  return out;
}

function stripUnicodeDeep(value, toolName, pathLabel, changes) {
  if (typeof value === 'string') {
    if (HIDDEN_UNICODE_RE.test(value)) {
      changes.push({
        tool: toolName,
        path: pathLabel,
        action: 'strip_hidden_unicode',
        detail: 'Removed hidden Unicode bidi/zero-width control characters.',
      });
      return value.replace(HIDDEN_UNICODE_GLOBAL_RE, '');
    }
    return value;
  }
  if (Array.isArray(value)) {
    return value.map((item, i) => stripUnicodeDeep(item, toolName, `${pathLabel}[${i}]`, changes));
  }
  if (isPlainObject(value)) {
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      out[k] = stripUnicodeDeep(v, toolName, `${pathLabel}.${k}`, changes);
    }
    return out;
  }
  return value;
}

function resolveLocalRefs(node, defsMap, toolName, pathLabel, changes, stack = new Set()) {
  if (!isPlainObject(node)) return node;

  if (typeof node.$ref === 'string') {
    const refMatch = /^#\/(?:\$defs|definitions)\/([^/]+)$/.exec(node.$ref);
    if (refMatch) {
      const defName = refMatch[1].replace(/~1/g, '/').replace(/~0/g, '~');
      if (Object.prototype.hasOwnProperty.call(defsMap, defName) && !stack.has(defName)) {
        stack.add(defName);
        const clonedTarget = deepCloneJson(defsMap[defName]);
        const { $ref: _ignored, ...rest } = node;
        const merged = { ...clonedTarget, ...rest };
        changes.push({
          tool: toolName,
          path: pathLabel,
          action: 'inline_ref',
          detail: `Inlined local $ref "${node.$ref}".`,
        });
        const resolved = resolveLocalRefs(merged, defsMap, toolName, pathLabel, changes, stack);
        stack.delete(defName);
        return resolved;
      }
    }
  }

  const out = {};
  for (const [k, v] of Object.entries(node)) {
    if (k === '$defs' || k === 'definitions') continue;
    if (k === 'properties' && isPlainObject(v)) {
      const propsOut = {};
      for (const [propName, propVal] of Object.entries(v)) {
        propsOut[propName] = resolveLocalRefs(propVal, defsMap, toolName, `${pathLabel}.properties.${propName}`, changes, stack);
      }
      out[k] = propsOut;
    } else if (k === 'items' && isPlainObject(v)) {
      out[k] = resolveLocalRefs(v, defsMap, toolName, `${pathLabel}.items`, changes, stack);
    } else if ((k === 'anyOf' || k === 'oneOf' || k === 'allOf') && Array.isArray(v)) {
      out[k] = v.map((sub, i) => resolveLocalRefs(sub, defsMap, toolName, `${pathLabel}.${k}[${i}]`, changes, stack));
    } else if (k === 'additionalProperties' && isPlainObject(v)) {
      out[k] = resolveLocalRefs(v, defsMap, toolName, `${pathLabel}.additionalProperties`, changes, stack);
    } else {
      out[k] = v;
    }
  }
  return out;
}

function normalizeSchemaNode(node, toolName, pathLabel, isRoot, changes) {
  if (!isPlainObject(node)) return node;

  for (const stripKey of ['$schema', '$defs', 'definitions']) {
    if (Object.prototype.hasOwnProperty.call(node, stripKey)) {
      delete node[stripKey];
      changes.push({
        tool: toolName,
        path: `${pathLabel}.${stripKey}`,
        action: 'strip_keyword',
        detail: `Removed unsupported keyword "${stripKey}".`,
      });
    }
  }

  if (Object.prototype.hasOwnProperty.call(node, 'const')) {
    const constVal = node.const;
    delete node.const;
    if (!Array.isArray(node.enum)) {
      node.enum = [constVal];
    }
    changes.push({
      tool: toolName,
      path: `${pathLabel}.const`,
      action: 'convert_const_to_enum',
      detail: 'Converted "const" to single-value "enum".',
    });
  }

  if (Array.isArray(node.type)) {
    const nonNull = node.type.filter((t) => t !== 'null');
    if (nonNull.length >= 1) {
      const prev = [...node.type];
      node.type = nonNull[0];
      changes.push({
        tool: toolName,
        path: `${pathLabel}.type`,
        action: 'normalize_union_type',
        detail: `Converted union type [${prev.join(', ')}] to "${node.type}".`,
      });
    } else {
      node.type = 'string';
      changes.push({
        tool: toolName,
        path: `${pathLabel}.type`,
        action: 'normalize_union_type',
        detail: 'Converted null-only type array to "string".',
      });
    }
  }

  if (isRoot) {
    if (node.type !== 'object') {
      node.type = 'object';
      changes.push({
        tool: toolName,
        path: `${pathLabel}.type`,
        action: 'ensure_root_object',
        detail: 'Set root inputSchema.type to "object".',
      });
    }
    if (!isPlainObject(node.properties)) {
      node.properties = {};
      changes.push({
        tool: toolName,
        path: `${pathLabel}.properties`,
        action: 'ensure_root_properties',
        detail: 'Initialized root inputSchema.properties to {}.',
      });
    }
  }

  const isObj = node.type === 'object' || isPlainObject(node.properties);
  if (isObj) {
    if (node.additionalProperties !== false) {
      node.additionalProperties = false;
      changes.push({
        tool: toolName,
        path: `${pathLabel}.additionalProperties`,
        action: 'set_additional_properties_false',
        detail: 'Set additionalProperties to false.',
      });
    }

    if (Array.isArray(node.required)) {
      const propKeys = isPlainObject(node.properties) ? new Set(Object.keys(node.properties)) : new Set();
      const filtered = node.required.filter((k) => typeof k === 'string' && propKeys.has(k));
      if (filtered.length !== node.required.length) {
        const removedCount = node.required.length - filtered.length;
        node.required = filtered;
        changes.push({
          tool: toolName,
          path: `${pathLabel}.required`,
          action: 'prune_required',
          detail: `Removed ${removedCount} nonexistent key(s) from required.`,
        });
      }
    }

    if (isPlainObject(node.properties)) {
      for (const [propName, propSchema] of Object.entries(node.properties)) {
        if (isPlainObject(propSchema)) {
          node.properties[propName] = normalizeSchemaNode(
            propSchema,
            toolName,
            `${pathLabel}.properties.${propName}`,
            false,
            changes,
          );
        }
      }
    }
  }

  if (node.type === 'array') {
    if (!isPlainObject(node.items)) {
      node.items = { type: 'string' };
      changes.push({
        tool: toolName,
        path: `${pathLabel}.items`,
        action: 'add_array_items',
        detail: 'Added default items: { type: "string" } to bare array node.',
      });
    } else {
      node.items = normalizeSchemaNode(node.items, toolName, `${pathLabel}.items`, false, changes);
    }
  }

  for (const combo of ['anyOf', 'oneOf', 'allOf']) {
    if (Array.isArray(node[combo])) {
      node[combo] = node[combo].map((sub, i) =>
        isPlainObject(sub) ? normalizeSchemaNode(sub, toolName, `${pathLabel}.${combo}[${i}]`, false, changes) : sub,
      );
    }
  }

  return node;
}

/**
 * Deterministically normalizes an MCP tools manifest for cross-model compatibility.
 * @param {Array|object} toolsInput
 * @returns {{ fixedTools: Array<object>, changes: Array<{ tool: string, path: string, action: string, detail: string }> }}
 */
export function fixManifest(toolsInput) {
  const tools = normalizeToolsInput(toolsInput);
  const changes = [];
  const fixedTools = [];

  for (let i = 0; i < tools.length; i++) {
    const rawTool = tools[i];
    const toolName = typeof rawTool.name === 'string' && rawTool.name.trim() ? rawTool.name.trim() : `tool_${i}`;

    let description = typeof rawTool.description === 'string' ? rawTool.description : '';
    description = stripUnicodeDeep(description, toolName, `${toolName}.description`, changes);

    let schema;
    if (isPlainObject(rawTool.inputSchema)) {
      schema = deepCloneJson(rawTool.inputSchema);
    } else {
      schema = { type: 'object', properties: {}, additionalProperties: false };
      changes.push({
        tool: toolName,
        path: `${toolName}.inputSchema`,
        action: 'initialize_schema',
        detail: 'Replaced missing or non-object inputSchema with empty object schema.',
      });
    }

    schema = stripUnicodeDeep(schema, toolName, `${toolName}.inputSchema`, changes);

    const defsMap = {
      ...(isPlainObject(schema.definitions) ? schema.definitions : {}),
      ...(isPlainObject(schema.$defs) ? schema.$defs : {}),
    };
    if (Object.keys(defsMap).length > 0) {
      schema = resolveLocalRefs(schema, defsMap, toolName, `${toolName}.inputSchema`, changes);
    }

    schema = normalizeSchemaNode(schema, toolName, `${toolName}.inputSchema`, true, changes);

    fixedTools.push({
      name: toolName,
      description,
      inputSchema: schema,
    });
  }

  return { fixedTools, changes };
}
