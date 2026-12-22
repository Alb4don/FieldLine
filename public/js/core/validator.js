import { deepFreeze } from './freeze.js';

export const LIMITS = deepFreeze({
  characters: 65536,
  lines: 512,
  lineLength: 16384
});

const reject = (code) => deepFreeze({ ok: false, code });

const ACCEPT = deepFreeze({ ok: true });

export function validateRaw(input) {
  if (typeof input !== 'string') {
    return reject('type');
  }
  if (input.length === 0) {
    return reject('empty');
  }
  if (input.length > LIMITS.characters) {
    return reject('size');
  }
  let lines = 1;
  let length = 0;
  for (let i = 0; i < input.length; i += 1) {
    const code = input.charCodeAt(i);
    if (code === 0x0a) {
      lines += 1;
      length = 0;
      if (lines > LIMITS.lines) {
        return reject('lines');
      }
    } else if (code === 0x0d) {
      if (input.charCodeAt(i + 1) !== 0x0a) {
        return reject('bare-cr');
      }
    } else if (code === 0) {
      return reject('nul');
    } else if (code !== 0x09 && (code < 0x20 || code > 0x7e)) {
      return reject('charset');
    } else {
      length += 1;
      if (length > LIMITS.lineLength) {
        return reject('line-length');
      }
    }
  }
  return ACCEPT;
}
