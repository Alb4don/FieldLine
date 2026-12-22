import assert from 'node:assert/strict';
import { test } from 'node:test';
import { LIMITS, validateRaw } from '../../public/js/core/validator.js';

const codeOf = (input) => validateRaw(input).code ?? 'ok';

const CASES = [
  ['accepts CRLF', 'HTTP/1.1 200 OK\r\nA: b\r\n', 'ok'],
  ['accepts LF', 'HTTP/1.1 200 OK\nA: b\n', 'ok'],
  ['accepts horizontal tab', 'A:\tb', 'ok'],
  ['rejects empty input', '', 'empty'],
  ['rejects NUL', 'A: b\0c', 'nul'],
  ['rejects bare CR in a line', 'A: b\rC: d', 'bare-cr'],
  ['rejects bare CR at the end', 'A: b\r', 'bare-cr'],
  ['rejects CR CR LF', 'A: b\r\r\n', 'bare-cr'],
  ['rejects escape', 'A: \u001b[31m', 'charset'],
  ['rejects DEL', 'A: \u007f', 'charset'],
  ['rejects vertical tab', 'A: \u000b', 'charset'],
  ['rejects Latin-1', 'A: \u00e9', 'charset'],
  ['rejects bidirectional override', 'A: \u202e', 'charset'],
  ['rejects line separator', 'A: b\u2028C: d', 'charset'],
  ['rejects surrogate pairs', 'A: \u{1f600}', 'charset'],
  ['accepts the longest line', 'a'.repeat(LIMITS.lineLength), 'ok'],
  ['rejects a longer line', 'a'.repeat(LIMITS.lineLength + 1), 'line-length'],
  ['accepts the most lines', '\n'.repeat(LIMITS.lines - 1), 'ok'],
  ['rejects more lines', '\n'.repeat(LIMITS.lines), 'lines'],
  ['accepts the largest input', `${'a'.repeat(16383)}\n`.repeat(4), 'ok'],
  ['rejects larger input', `${'a'.repeat(16383)}\n`.repeat(4) + 'a', 'size']
];

for (const [name, input, expected] of CASES) {
  test(`validator ${name}`, () => assert.equal(codeOf(input), expected));
}

test('validator rejects non-string input', () => {
  for (const value of [null, undefined, 1, {}, []]) {
    assert.equal(codeOf(value), 'type');
  }
});
