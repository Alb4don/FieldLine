import { isDigit, isDigits, isToken, trimBlank } from './chars.js';
import { deepFreeze } from './freeze.js';

const SINGLETON_FIELDS = new Set([
  'access-control-allow-credentials',
  'access-control-allow-origin',
  'access-control-max-age',
  'age',
  'content-disposition',
  'content-length',
  'content-location',
  'content-range',
  'content-type',
  'cross-origin-embedder-policy',
  'cross-origin-embedder-policy-report-only',
  'cross-origin-opener-policy',
  'cross-origin-opener-policy-report-only',
  'cross-origin-resource-policy',
  'date',
  'etag',
  'expect-ct',
  'expires',
  'last-modified',
  'location',
  'public-key-pins',
  'public-key-pins-report-only',
  'retry-after',
  'server',
  'strict-transport-security',
  'x-content-type-options',
  'x-frame-options',
  'x-xss-protection'
]);

const LIST_FIELDS = new Set([
  'accept-ranges',
  'access-control-allow-headers',
  'access-control-allow-methods',
  'access-control-expose-headers',
  'allow',
  'alt-svc',
  'cache-control',
  'clear-site-data',
  'connection',
  'content-encoding',
  'content-language',
  'content-security-policy',
  'content-security-policy-report-only',
  'link',
  'permissions-policy',
  'pragma',
  'proxy-authenticate',
  'referrer-policy',
  'reporting-endpoints',
  'server-timing',
  'trailer',
  'transfer-encoding',
  'upgrade',
  'vary',
  'via',
  'www-authenticate'
]);

const reject = (code, line) => deepFreeze({ ok: false, code, line });

function splitLines(input) {
  const lines = input.split('\n');
  return lines.map((line) => (line.endsWith('\r') ? line.slice(0, -1) : line));
}

function parseStatusLine(line) {
  if (!line.startsWith('HTTP/') || line.length < 6 || !isDigit(line[5])) {
    return null;
  }
  let at = 6;
  if (line[at] === '.') {
    if (at + 1 >= line.length || !isDigit(line[at + 1])) {
      return null;
    }
    at += 2;
  }
  const version = line.slice(5, at);
  if (line[at] !== ' ') {
    return null;
  }
  const digits = line.slice(at + 1, at + 4);
  if (digits.length !== 3 || !isDigits(digits)) {
    return null;
  }
  const code = Number(digits);
  const rest = line.slice(at + 4);
  if (code < 100 || code > 599 || (rest !== '' && rest[0] !== ' ')) {
    return null;
  }
  return { version, code, reason: trimBlank(rest) };
}

function parseFieldLine(line) {
  const colon = line.indexOf(':');
  if (colon < 1) {
    return null;
  }
  const name = line.slice(0, colon);
  if (!isToken(name)) {
    return null;
  }
  return { name, value: trimBlank(line.slice(colon + 1)) };
}

function dispositionOf(key, values) {
  if (values.length === 1) {
    return 'single';
  }
  if (LIST_FIELDS.has(key)) {
    return 'merged';
  }
  if (SINGLETON_FIELDS.has(key)) {
    return values.every((value) => value === values[0]) ? 'repeated' : 'conflicting';
  }
  return 'separate';
}

function buildFields(entries) {
  const grouped = new Map();
  for (const entry of entries) {
    const key = entry.name.toLowerCase();
    const group = grouped.get(key);
    if (group) {
      group.values.push(entry.value);
    } else {
      grouped.set(key, { name: entry.name, key, values: [entry.value] });
    }
  }
  return [...grouped.values()].map((group) => {
    const disposition = dispositionOf(group.key, group.values);
    return {
      name: group.name,
      key: group.key,
      values: group.values,
      disposition,
      combined: disposition === 'separate' ? null : group.values.join(', ')
    };
  });
}

export function parseResponse(input) {
  const lines = splitLines(input);
  const status = parseStatusLine(lines[0]);
  if (!status) {
    return reject('status-line', 0);
  }
  const entries = [];
  let ignoredLines = 0;
  for (let i = 1; i < lines.length; i += 1) {
    const line = lines[i];
    if (line === '') {
      ignoredLines = lines.slice(i + 1).filter((rest) => rest !== '').length;
      break;
    }
    if (line[0] === ' ' || line[0] === '\t') {
      return reject('folding', i);
    }
    const entry = parseFieldLine(line);
    if (!entry) {
      return reject('field-line', i);
    }
    entries.push(entry);
  }
  return deepFreeze({
    ok: true,
    response: { status, fields: buildFields(entries), ignoredLines }
  });
}

export function findField(response, key) {
  return response.fields.find((field) => field.key === key) ?? null;
}
