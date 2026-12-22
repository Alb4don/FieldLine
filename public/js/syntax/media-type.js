import { isToken, splitPair, splitQuoted, unquote } from '../core/chars.js';

export function parseMediaType(value) {
  const [head, ...rest] = splitQuoted(value, ';');
  const slash = head.indexOf('/');
  if (slash === -1 || !isToken(head.slice(0, slash)) || !isToken(head.slice(slash + 1))) {
    return null;
  }
  let charset = null;
  for (const part of rest) {
    const pair = splitPair(part);
    if (charset === null && pair.value !== null && pair.name.toLowerCase() === 'charset') {
      charset = unquote(pair.value).toLowerCase();
    }
  }
  return { essence: head.toLowerCase(), charset };
}
