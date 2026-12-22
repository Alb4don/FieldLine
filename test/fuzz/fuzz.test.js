import assert from 'node:assert/strict';
import { test } from 'node:test';
import { LIMITS, validateRaw } from '../../public/js/core/validator.js';
import { parseResponse } from '../../public/js/core/parser.js';
import { parseSetCookie } from '../../public/js/syntax/cookie.js';
import { parsePolicies } from '../../public/js/syntax/csp.js';
import { parseDictionary, parseTokenItem } from '../../public/js/syntax/structured.js';
import { createSuite, html } from '../support/analysis.js';

const SEED = Number(process.env.FUZZ_SEED ?? 20261222);
const RUNS = Number(process.env.FUZZ_RUNS ?? 5000);

function generator(seed) {
  let state = seed >>> 0;
  const next = () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = state;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  const below = (n) => Math.floor(next() * n);
  const pick = (items) => items[below(items.length)];
  const text = (max, chars) => Array.from({ length: below(max) }, chars).join('');
  return { below, pick, text };
}

const { analyze, registry } = createSuite();
const NAMES = [...new Set(registry.list().flatMap((rule) => rule.fields))];
const FRAGMENTS = [
  "'self'", "'none'", "'unsafe-inline'", "'nonce-a'", '*', 'https:', 'script-src', 'default-src', 'frame-ancestors', ';', ',', '=', '"',
  '\\', '(', ')', ' ', '\t', 'a', '0', 'max-age', 'Secure', '; Path=/', '__Host-a=b', 'null', 'true', 'nosniff', '<script>', '%0d%0a',
  '__proto__', 'camera=()', 'text/html', '; charset=', '-1', '99999999999999999999'
];

test(`random code units never throw and are accepted only if valid (seed ${SEED})`, () => {
  const { below, pick, text } = generator(SEED);
  for (let i = 0; i < RUNS; i += 1) {
    const input = text(pick([4, 120]), () => String.fromCharCode(pick([below(256), below(65536), 10, 13, 58, 32])));
    const allowed = input.length > 0 && !/\r(?!\n)/.test(input) && /^[\t\n\r\x20-\x7e]*$/.test(input);
    assert.equal(validateRaw(input).ok, allowed);
    assert.equal(typeof analyze(input).ok, 'boolean');
    assert.notEqual(analyze(input).code, 'fault');
  }
});

test('random header blocks keep every field value and never fault', () => {
  const { below, pick, text } = generator(SEED + 1);
  for (let i = 0; i < RUNS; i += 1) {
    const entries = Array.from({ length: 1 + below(8) }, () => [pick(NAMES), text(14, () => pick(FRAGMENTS))]);
    const eol = pick(['\n', '\r\n']);
    const input = ['HTTP/1.1 200 OK', ...entries.map(([name, value]) => `${name}: ${value}`)].join(eol);
    const parsed = parseResponse(input);
    assert.ok(parsed.ok);
    assert.equal(parsed.response.fields.flatMap((field) => field.values).length, entries.length);
    const outcome = analyze(input);
    assert.ok(outcome.ok, input);
    assert.equal(outcome.report.findings.length, registry.list().length);
  }
});

test('field order of different names does not change any finding', () => {
  const { below, pick, text } = generator(SEED + 2);
  for (let i = 0; i < RUNS / 10; i += 1) {
    const names = [...new Set(Array.from({ length: 6 }, () => pick(NAMES)))];
    const lines = names.map((name) => `${name}: ${text(8, () => pick(FRAGMENTS))}`);
    const rotated = [...lines.slice(below(lines.length)), ...lines].filter((line, at, all) => all.indexOf(line) === at);
    assert.deepEqual(analyze(html(...rotated)).report, analyze(html(...lines)).report);
  }
});

test('tokenizers never throw on random fragments', () => {
  const { pick, text } = generator(SEED + 3);
  for (let i = 0; i < RUNS; i += 1) {
    const input = text(30, () => pick(FRAGMENTS));
    parsePolicies(input);
    parseSetCookie(input);
    parseDictionary(input);
    parseTokenItem(input);
  }
});

test('mutations of a valid block either parse or are rejected', () => {
  const { below, text } = generator(SEED + 4);
  const base = html("Content-Security-Policy: default-src 'self'; script-src 'nonce-a'", 'Set-Cookie: a=b; Secure', 'Vary: Origin');
  for (let i = 0; i < RUNS; i += 1) {
    const at = below(base.length);
    const input = base.slice(0, at) + text(4, () => String.fromCharCode(below(160))) + base.slice(at + below(4));
    assert.notEqual(analyze(input).code, 'fault');
  }
});

for (const [name, input, code] of [
  ['CR only', 'HTTP/1.1 200 OK\r\nA: b\rSet-Cookie: x=1', 'bare-cr'],
  ['NUL before colon', 'HTTP/1.1 200 OK\r\nA\0: b', 'nul'],
  ['folded continuation', 'HTTP/1.1 200 OK\r\nA: b\r\n Set-Cookie: x=1', 'folding'],
  ['Unicode line separator', 'HTTP/1.1 200 OK\r\nA: b\u2028Set-Cookie: x=1', 'charset'],
  ['Unicode character that narrows to LF', 'HTTP/1.1 200 OK\r\nA: b\u010aSet-Cookie: x=1', 'charset'],
  ['space before colon', 'HTTP/1.1 200 OK\r\nSet-Cookie : x=1', 'field-line']
]) {
  test(`injection sequence is rejected: ${name}`, () => assert.equal(analyze(input).code, code));
}

test('headers injected after a blank line are not analyzed and are counted', () => {
  const { report } = analyze('HTTP/1.1 200 OK\r\nA: b\r\n\r\nSet-Cookie: x=1\r\n');
  assert.equal(report.ignoredLines, 1);
  assert.equal(report.findings.find((item) => item.ruleId === 'set-cookie').status, 'not-applicable');
});

test('percent-encoded line breaks stay literal text', () => {
  const { report } = analyze(html('X-Generator: a%0d%0aSet-Cookie: x=1'));
  assert.deepEqual(report.findings.find((item) => item.ruleId === 'x-generator').observed, ['a%0d%0aSet-Cookie: x=1']);
});

function fill(prefix, unit) {
  const lines = ['HTTP/1.1 200 OK'];
  let size = lines[0].length + 1;
  while (size + 16000 < LIMITS.characters && lines.length < LIMITS.lines) {
    const line = prefix + unit.repeat(Math.floor((15900 - prefix.length) / unit.length));
    lines.push(line);
    size += line.length + 1;
  }
  return lines.join('\n');
}

for (const [name, input] of [
  ['CSP separators', fill('Content-Security-Policy: ', 'a;')],
  ['CSP commas', fill('Content-Security-Policy: ', 'a,')],
  ['CSP sources', fill('Content-Security-Policy: script-src ', "'nonce-a' ")],
  ['cookie attributes', fill('Set-Cookie: a=b', ';a')],
  ['quotes', fill('Permissions-Policy: a=', '"\\')],
  ['nested lists', fill('Permissions-Policy: a=', '(')],
  ['many cookies', ['HTTP/1.1 200 OK', ...Array(LIMITS.lines - 1).fill('Set-Cookie: a=b')].join('\n')],
  ['many distinct names', ['HTTP/1.1 200 OK', ...Array.from({ length: LIMITS.lines - 1 }, (_, i) => `x-${i}: y`)].join('\n')],
  ['distinct CSP names', `HTTP/1.1 200 OK\nContent-Security-Policy: ${Array.from({ length: 3200 }, (_, i) => i.toString(36)).join(';')}`]
]) {
  test(`largest accepted input stays bounded: ${name}`, () => {
    analyze(input);
    const start = performance.now();
    const outcome = analyze(input);
    const elapsed = performance.now() - start;
    assert.ok(outcome.ok, outcome.code);
    assert.ok(elapsed < 250, `${elapsed} ms`);
  });
}
