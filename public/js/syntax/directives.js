import { splitPair, splitQuoted, unquote } from '../core/chars.js';

export function parseDirectives(value, separator) {
  return splitQuoted(value, separator)
    .filter((part) => part !== '')
    .map((part) => {
      const pair = splitPair(part);
      return {
        name: pair.name.toLowerCase(),
        value: pair.value === null ? null : unquote(pair.value)
      };
    });
}
