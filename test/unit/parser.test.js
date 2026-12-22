import assert from 'node:assert/strict';
import { test } from 'node:test';
import { findField, parseResponse } from '../../public/js/core/parser.js';

const START = 'HTTP/1.1 200 OK\r\n';
const field = (input, key) => findField(parseResponse(START + input).response, key);

test('parser gives the same result for CRLF, LF and mixed line endings', () => {
  const crlf = parseResponse('HTTP/1.1 200 OK\r\nA: 1\r\nB: 2\r\n\r\n');
  assert.deepEqual(parseResponse('HTTP/1.1 200 OK\nA: 1\nB: 2\n\n'), crlf);
  assert.deepEqual(parseResponse('HTTP/1.1 200 OK\nA: 1\r\nB: 2\n\n'), crlf);
});

for (const [line, version, code, reason] of [
  ['HTTP/1.1 200 OK', '1.1', 200, 'OK'],
  ['HTTP/1.0 404 Not Found', '1.0', 404, 'Not Found'],
  ['HTTP/2 200 ', '2', 200, ''],
  ['HTTP/3 503', '3', 503, '']
]) {
  test(`parser reads status line ${JSON.stringify(line)}`, () => {
    assert.deepEqual(parseResponse(line).response.status, { version, code, reason });
  });
}

for (const line of [
  'HTTP/1.1', 'HTTP/1.1 20', 'HTTP/1.1 2000', 'HTTP/1.1 099 X', 'HTTP/1.1 600 X', 'HTTP/1.1  200 OK',
  'http/1.1 200 OK', 'HTTP/x 200 OK', 'HTTP/1. 200 OK', 'HTTP/1.1 200OK', 'GET / HTTP/1.1', ' HTTP/1.1 200 OK', 'HTTP/', 'A: b'
]) {
  test(`parser rejects status line ${JSON.stringify(line)}`, () => {
    assert.deepEqual(parseResponse(`${line}\nA: b`), { ok: false, code: 'status-line', line: 0 });
  });
}

test('parser rejects folded headers', () => {
  assert.deepEqual(parseResponse(`${START}A: b\r\n c\r\n`), { ok: false, code: 'folding', line: 2 });
  assert.equal(parseResponse(`${START}A: b\n\tc`).code, 'folding');
});

for (const line of [': x', 'No colon', 'A : b', 'A b: c', 'A(b): c', '"A": b', 'A/b: c', 'A@b: c']) {
  test(`parser rejects field line ${JSON.stringify(line)}`, () => {
    assert.deepEqual(parseResponse(START + line), { ok: false, code: 'field-line', line: 1 });
  });
}

test('parser accepts every token character in a name', () => {
  const name = "!#$%&'*+-.^_`|~09azAZ";
  assert.equal(field(`${name}: v`, name.toLowerCase()).combined, 'v');
});

test('parser matches names without regard to case and keeps the original spelling', () => {
  assert.equal(field('X-FRAME-options: DENY', 'x-frame-options').name, 'X-FRAME-options');
});

test('parser trims spaces and tabs and keeps empty values and colons', () => {
  assert.equal(field('A: \t b c \t', 'a').combined, 'b c');
  assert.equal(field('A:', 'a').combined, '');
  assert.equal(field('A: b:c', 'a').combined, 'b:c');
});

test('parser merges repeated list-based fields in order', () => {
  const vary = field('Vary: Origin\r\nX: 1\r\nvary: Accept', 'vary');
  assert.equal(vary.disposition, 'merged');
  assert.equal(vary.combined, 'Origin, Accept');
});

test('parser flags repeated single-value fields', () => {
  assert.equal(field('X-Frame-Options: DENY\r\nX-Frame-Options: SAMEORIGIN', 'x-frame-options').disposition, 'conflicting');
  assert.equal(field('X-Frame-Options: DENY\r\nX-Frame-Options: DENY', 'x-frame-options').disposition, 'repeated');
});

test('parser never merges Set-Cookie or fields of unknown grammar', () => {
  for (const name of ['Set-Cookie', 'X-Unknown']) {
    const result = field(`${name}: a=1\r\n${name}: b=2`, name.toLowerCase());
    assert.equal(result.disposition, 'separate');
    assert.equal(result.combined, null);
    assert.deepEqual(result.values, ['a=1', 'b=2']);
  }
});

test('parser stops at the first blank line and counts what follows', () => {
  const { response } = parseResponse(`${START}A: 1\r\n\r\nInjected: yes\r\n<p>\r\n\r\n`);
  assert.deepEqual(response.fields.map((item) => item.key), ['a']);
  assert.equal(response.ignoredLines, 2);
});

test('parser handles names that match object prototype members', () => {
  const { response } = parseResponse(`${START}__proto__: a\r\nconstructor: b\r\nhasOwnProperty: c`);
  assert.deepEqual(response.fields.map((item) => item.values[0]), ['a', 'b', 'c']);
  assert.equal({}.a, undefined);
});

test('parser returns deeply frozen data', () => {
  const { response } = parseResponse(`${START}A: 1`);
  assert.throws(() => response.fields.push(1), TypeError);
  assert.throws(() => { response.fields[0].values[0] = 'x'; }, TypeError);
});
