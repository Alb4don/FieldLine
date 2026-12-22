import assert from 'node:assert/strict';
import { test } from 'node:test';
import { deriveContext } from '../../public/js/core/context.js';
import { parseResponse } from '../../public/js/core/parser.js';
import { analyze, finding, response, verdict } from '../support/analysis.js';

const kind = (status, ...lines) => deriveContext(parseResponse([`HTTP/1.1 ${status}`, ...lines].join('\n')).response).kind;

for (const [expected, status, ...lines] of [
  ['document', '200 OK', 'Content-Type: text/html'],
  ['document', '404 Not Found', 'Content-Type: application/xhtml+xml'],
  ['redirect', '302 Found', 'Location: /x', 'Content-Type: text/html'],
  ['document', '302 Found', 'Content-Type: text/html'],
  ['bodyless', '204 No Content', 'Content-Type: text/html'],
  ['bodyless', '304 Not Modified'],
  ['bodyless', '101 Switching Protocols'],
  ['data', '200 OK', 'Content-Type: application/json'],
  ['data', '400 Bad Request', 'Content-Type: application/problem+json; charset=utf-8'],
  ['xml', '200 OK', 'Content-Type: image/svg+xml'],
  ['subresource', '200 OK', 'Content-Type: image/png'],
  ['unknown', '200 OK'],
  ['unknown', '200 OK', 'Content-Type: nonsense']
]) {
  test(`context is ${expected} for ${status} ${lines.join(' ')}`, () => assert.equal(kind(status, ...lines), expected));
}

const RENDERING_RULES = [
  'content-security-policy', 'x-frame-options', 'cross-origin-opener-policy', 'cross-origin-embedder-policy',
  'permissions-policy', 'referrer-policy'
];

for (const [name, input] of [
  ['redirect', response(['Location: https://a.example/'], 'HTTP/1.1 301 Moved Permanently')],
  ['JSON', response(['Content-Type: application/json'])],
  ['no content', response([], 'HTTP/1.1 204 No Content')],
  ['image', response(['Content-Type: image/png'])]
]) {
  test(`rendering rules are suppressed for ${name}`, () => {
    for (const id of RENDERING_RULES) {
      assert.equal(verdict(input, id), 'not-applicable', id);
    }
  });
}

test('missing HSTS is downgraded on a redirect because the scheme is unknown', () => {
  assert.equal(verdict(response(['Location: https://a.example/'], 'HTTP/1.1 301 Moved'), 'strict-transport-security'), 'warning/medium');
  assert.equal(verdict(response([]), 'strict-transport-security'), 'fail/high');
});

test('missing CSP is downgraded for SVG', () => {
  assert.equal(verdict(response(['Content-Type: image/svg+xml']), 'content-security-policy'), 'warning/medium');
});

test('a downgraded finding states the reason and a full one does not', () => {
  const notes = (...lines) => finding(response(lines), 'content-security-policy').notes.join(' ');
  assert.ok(notes('Content-Type: image/svg+xml').includes('Downgraded'));
  assert.equal(notes('Content-Type: text/html'), '');
});

test('analysis is deterministic', () => {
  const input = response(['Content-Type: text/html', 'Server: x/1']);
  assert.deepEqual(analyze(input), analyze(input));
});
