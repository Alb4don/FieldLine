import { every, isAlpha, isDigit, isDigits } from '../core/chars.js';

const isHostChar = (ch) => isAlpha(ch) || isDigit(ch) || '-._[]:'.includes(ch);

const isSchemeChar = (ch) => isAlpha(ch) || isDigit(ch) || '+-.'.includes(ch);

export function parseOrigin(value) {
  const at = value.indexOf('://');
  if (at < 1 || !isAlpha(value[0]) || !every(value.slice(0, at), isSchemeChar)) {
    return null;
  }
  const authority = value.slice(at + 3);
  if (!every(authority, isHostChar)) {
    return null;
  }
  const colon = authority.lastIndexOf(':');
  const hasPort = colon !== -1 && !authority.endsWith(']');
  if (hasPort && (colon === 0 || !isDigits(authority.slice(colon + 1)))) {
    return null;
  }
  return { scheme: value.slice(0, at).toLowerCase() };
}
